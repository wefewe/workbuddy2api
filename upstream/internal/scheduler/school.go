// school.go 开学季任务与夜猫子任务的脚本类排程：从系统 crontab 迁入 Go scheduler。
//
// 背景：school（12:00）与 cat（01:00 夜猫窗口）原由系统 crontab 调
// scripts/school_open_day_cron.sh 执行——依赖外部系统 cron、容器重建可能丢失、
// 不在 config 里配置。迁入后成为第五、第六类任务，时点由 schedule.school_hours /
// schedule.cat_hours 配置，school_open_day_cron.sh 保留为手动触发入口。
package scheduler

import (
	"context"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// 完整 Compose 的工作目录是 /conf，程序和脚本在 /app。发布包优先
// 使用可执行文件旁的脚本；go run 和 go test 仍从工作目录向上查找。
func repoRoot() string {
	exe, _ := os.Executable()
	start, _ := os.Getwd()
	return scriptRoot(exe, start)
}

func scriptRoot(exe, start string) string {
	if exe != "" {
		root := filepath.Dir(exe)
		for _, name := range []string{"school_open_day_2026.py", "task_runner.py"} {
			if file, err := os.Stat(filepath.Join(root, "scripts", name)); err == nil && file.Mode().IsRegular() {
				return root
			}
		}
	}
	if start == "" {
		return "."
	}
	dir := start
	for {
		if _, err := os.Stat(filepath.Join(dir, "scripts", "school_open_day_2026.py")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return start
		}
		dir = parent
	}
}

// scriptRunner 脚本子进程的最小执行面：可被测试替换，避免测试真正拉起 python3。
type scriptRunner interface {
	SetDir(string)
	Run() error
}

// scriptCmd exec.Cmd 适配器：把 exec.Cmd 的 Dir 字段包装成 SetDir 方法，
// 满足 scriptRunner 接口（exec.Cmd 本身只有字段没有方法）。
type scriptCmd struct{ cmd *exec.Cmd }

func (c *scriptCmd) SetDir(dir string) { c.cmd.Dir = dir }
func (c *scriptCmd) SetContext(ctx context.Context) {
	c.cmd = exec.CommandContext(ctx, c.cmd.Path, c.cmd.Args[1:]...)
}
func (c *scriptCmd) SetAuthDir(dir string) {
	c.cmd.Env = append(c.cmd.Environ(), "WB2A_AUTHS="+dir, "WB2A_AUTH_DIR="+dir)
}
func (c *scriptCmd) Run() error { return c.cmd.Run() }

// newScriptCmd 构建脚本子进程。包级变量便于测试注入 fake（installFakeExec 覆盖）。
// 工作目录由调用方 SetDir 显式设置仓库根。
var newScriptCmd = func(program string, args ...string) scriptRunner {
	return &scriptCmd{cmd: exec.Command(program, args...)}
}

// pythonCmd 返回执行 scripts/*.py 的解释器名。
//
// 默认 "python3"，与容器/Linux 现状完全一致，行为零变更；WB2A_PYTHON
// 显式指定时优先，供解释器不叫 python3 的环境使用（命名对齐仓库 Go 侧
// WB2A_* env 约定，如 WB2A_AUTH_DIR / WB2A_LISTEN）。
//
// 需要该开关的原因：Windows 官方安装器只提供 python.exe，且 PATH 上常存在
// Microsoft Store 的 python3.exe App Execution Alias 存根——exec.Command 能找到
// 它却无法真正执行，脚本类任务统一报 `exit status 9009`。
// 设 WB2A_PYTHON=python 即可绕过。
func pythonCmd() string {
	if v := strings.TrimSpace(os.Getenv("WB2A_PYTHON")); v != "" {
		return v
	}
	return "python3"
}

// runScript 依次执行若干脚本命令：任一命令失败只记一行 WARN，不向上抛、
// 不影响调度主循环继续跑下一个时点。单命令失败不中断后续命令。
func runScript(name, root string, commands [][]string) {
	runScriptContext(context.Background(), name, root, "", commands)
}

func runScriptContext(ctx context.Context, name, root, authDir string, commands [][]string) {
	// 相对路径来自服务工作目录，不能让 Python 相对于脚本目录重新解释。
	if authDir != "" {
		abs, err := filepath.Abs(authDir)
		if err != nil {
			log.Printf("WARN: %s skipped: cannot resolve account directory", name)
			return
		}
		authDir = abs
	}
	for _, cmdArgs := range commands {
		if ctx.Err() != nil {
			return
		}
		c := newScriptCmd(cmdArgs[0], cmdArgs[1:]...)
		if setter, ok := c.(interface{ SetContext(context.Context) }); ok {
			setter.SetContext(ctx)
		}
		c.SetDir(root)
		if setter, ok := c.(interface{ SetAuthDir(string) }); ok && authDir != "" {
			setter.SetAuthDir(authDir)
		}
		if err := c.Run(); err != nil {
			log.Printf("WARN: %s (%s): %v", name, cmdArgs[1], err)
			continue
		}
		log.Printf("%s: ok (%s)", name, cmdArgs[1])
	}
}

// taskAccountFiles 返回脚本类任务（开学季 / 夜猫子）应当处理的账号文件名。
//
// 脚本原本以「ALL」扫 auths 目录，自己看不到账号级 skip_tasks（issue #437）。
// 这里由调度器先把「不参与任务」的账号剔除，再把剩余账号的文件名显式传给脚本：
// 两个脚本的 load_auth 都接受 `workbuddy*.json` 文件名，因此过滤逻辑只存在于
// 一处，也不需要改脚本本身。
//
// 保留普通调度冷却及手动摘除的既有语义。自动禁用、已到期和安全暂停
// 不交给脚本，避免后台继续使用已被拒绝的会话。
//
// Pool 为空（仅测试构造）时返回 nil，调用方保持原来的 ALL 行为。
func (s *Scheduler) taskAccountFiles() []string {
	if s.cfg.Pool == nil {
		return nil
	}
	var out []string
	for _, st := range s.cfg.Pool.List() {
		a := s.cfg.Pool.AuthByUID(st.UID)
		// 两个脚本只接入国内版接口，传参时即按凭据归属隔离。
		if !s.taskAccessReady(a) || a.NativeRealm() != "cn" {
			continue
		}
		name := strings.TrimSpace(a.FilePath)
		if name == "" {
			continue
		}
		out = append(out, filepath.Base(name))
	}
	return out
}

// 开启账号错峰时，由 Go 在每个脚本账号开始前保存进度，子进程只处理
// 当前文件，不再重复增加间隔。无错峰时继续用一个脚本处理整批。
func (s *Scheduler) scheduledScript(ctx context.Context, name, root, script string, flags ...string) bool {
	b := activeBatch(ctx)
	if b == nil {
		return false
	}
	run := func(targets []string) {
		if !b.task.activeToday() {
			return
		}
		args := append([]string{pythonCmd(), script}, targets...)
		runScriptContext(ctx, name, root, s.cfg.AuthDir, [][]string{append(args, flags...)})
	}
	var targets []string
	first := true
	for _, st := range s.batchAccounts(ctx) {
		a := s.cfg.Pool.AuthByUID(st.UID)
		if !s.taskAccessReady(a) || a.NativeRealm() != "cn" || strings.TrimSpace(a.FilePath) == "" || !b.contains(a) {
			continue
		}
		file := filepath.Base(a.FilePath)
		if b.task.MaxDelay == 0 {
			if s.taskFileCurrent(a) {
				targets = append(targets, file)
			}
			continue
		}
		if !s.waitAccount(ctx, &first, 0) {
			return true
		}
		if s.taskAccessReady(a) && s.startAccount(ctx, a) {
			run([]string{file})
		}
	}
	if len(targets) > 0 && ctx.Err() == nil {
		b.progress.mu.Lock()
		b.task.Pending = nil
		ok := b.progress.persist()
		b.progress.mu.Unlock()
		if ok {
			run(targets)
		}
	}
	return true
}

// RunSchoolNow 立即执行开学季任务：school_open_day_2026.py <accounts> --run --yes。
// 全量跑任务点亮 + 领奖 + 自动抽空抽奖余额。活动下线（in_period=false）时脚本
// 各段全量跳过、正常退出，不视为失败。失败只记 WARN。
func (s *Scheduler) RunSchoolNow() { s.runSchool(context.Background()) }

func (s *Scheduler) runSchool(ctx context.Context) {
	if s.cfg.Pool != nil {
		for _, account := range s.cfg.Pool.List() {
			if account.Realm == "cn" && !account.RealmUnavailable && s.cfg.Pool.RiskPaused(account.UID) {
				log.Printf("scheduled school skipped: token refresh safety pause")
				return
			}
		}
	}
	root := repoRoot()
	if s.scheduledScript(ctx, "school", root, "scripts/school_open_day_2026.py", "--run", "--yes") {
		return
	}
	targets := s.taskAccountFiles()
	if s.cfg.Pool != nil && len(targets) == 0 {
		log.Printf("scheduled school skipped: no account to run (all skip_tasks)")
		return
	}
	if len(targets) == 0 {
		targets = []string{"ALL"} // Pool 未注入（测试构造）：保持原有全量行为
	}
	args := append([]string{pythonCmd(), "scripts/school_open_day_2026.py"}, targets...)
	args = append(args, "--run", "--yes")
	runScriptContext(ctx, "school", root, s.cfg.AuthDir, [][]string{s.accountScriptArgs(ctx, args)})
}

// RunCatNow 立即执行夜猫子任务：task_runner.py ALL --yes --only black_cat。
// black_cat 时段敏感：夜猫窗口 23:00–08:00 CST 内最多补 1 次（task_runner 内部
// 判定，非窗口期打印 skip 正常退出）。失败只记 WARN。
func (s *Scheduler) RunCatNow() { s.runCat(context.Background()) }

func (s *Scheduler) runCat(ctx context.Context) {
	if s.cfg.Pool != nil {
		for _, account := range s.cfg.Pool.List() {
			if account.Realm == "cn" && !account.RealmUnavailable && s.cfg.Pool.RiskPaused(account.UID) {
				log.Printf("scheduled cat skipped: token refresh safety pause")
				return
			}
		}
	}
	root := repoRoot()
	if s.scheduledScript(ctx, "cat", root, "scripts/task_runner.py", "--yes", "--only", "black_cat") {
		return
	}
	targets := s.taskAccountFiles()
	if s.cfg.Pool != nil && len(targets) == 0 {
		log.Printf("scheduled cat skipped: no account to run (all skip_tasks)")
		return
	}
	if len(targets) == 0 {
		targets = []string{"ALL"} // Pool 未注入（测试构造）：保持原有全量行为
	}
	args := append([]string{pythonCmd(), "scripts/task_runner.py"}, targets...)
	args = append(args, "--yes", "--only", "black_cat")
	runScriptContext(ctx, "cat", root, s.cfg.AuthDir, [][]string{s.accountScriptArgs(ctx, args)})
}
