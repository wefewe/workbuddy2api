#!/usr/bin/env bash
# login.sh — WorkBuddy OAuth 登录 → 落盘 auth 文件
#
# 用法:
#   ./login.sh                 # 交互式选域（默认 1/国内版 cn）
#   ./login.sh --realm=global  # 传参优先，直达国际版
#   ./login.sh --realm=cn      # 传参优先，直达国内版
#   非交互（管道/cron）→ 回落默认 cn
#
# 流程:
#   1. 选域：--realm 传参优先；否则 stdin 是 tty → 交互式选域（go 侧 login realm
#      子命令提示 1)国内版 2)国际版，默认 1/cn）；非交互 → 回落 cn
#   2. POST /v2/plugin/auth/state 拿授权 URL（无 PKCE，state 由服务端签发）
#   3. 你在浏览器打开 URL 完成登录
#   4. 回到这里按 y → poll 拿 token+uid+nickname → 落盘凭证 → 仅国内个人账号检查签到活动
#   5. 重启 workbuddy2api 容器加载新账号
set +x  # Never trace the OAuth result or credentials.
set -euo pipefail
export PYTHONUTF8=1

cd "$(dirname "$0")"
AUTH_DIR="./auths"
CONTAINER="workbuddy2api"

mkdir -p "$AUTH_DIR" 2>/dev/null || true
# ─── auths/ 可写性预检（issue #160）：chown -R 10001 后 host 侧 uid 无写权限，
#      此时走完整 OAuth 再在落盘处失败 = 白跑一次浏览器授权。OAuth 启动前 fail-fast。───
if [[ -L "$AUTH_DIR" || ! -d "$AUTH_DIR" || ! -w "$AUTH_DIR" ]]; then
    echo "❌ 无法写入 $AUTH_DIR（auths/ 已归属容器 uid 10001？）" >&2
    echo "    请在容器内登录（无需 chown 回滚，属主自动正确）：" >&2
    echo "    docker compose exec -it wb2api bash -c './login.sh' && docker compose restart wb2api" >&2
    exit 1
fi

# login 工具：缺失或构建输入（*.go 与 go.mod/go.sum）比它新时重编——realm 路由
# 逻辑在 login 二进制里，过期的二进制会把 global 凭证打向 CN 端点，症状与
# 「token 过期」无法区分。
LOGIN_BIN="./login"
if [[ ! -x "$LOGIN_BIN" ]] || find . \( -name '*.go' -o -name 'go.mod' -o -name 'go.sum' \) -newer "$LOGIN_BIN" -print -quit | grep -q .; then
    if ! command -v go >/dev/null 2>&1; then
        echo "需要 go 构建 login（或镜像内置 /app/login）" >&2
        exit 1
    fi
    go build -o "$LOGIN_BIN" ./cmd/login
fi

# ─── realm 选域：--realm=cn|global 传参优先（跳过询问）──────────────
# 无传参：stdin 是 tty → 交互式选域（login realm 子命令负责提示+读数，go 侧逻辑可测）；
#         非交互（管道/cron，[ -t 0 ] 为假）→ 回落默认 cn 并提示。
REALM=""
if [[ $# -gt 0 && "$1" == --realm=* ]]; then
    REALM="${1#--realm=}"
fi
if [[ -z "$REALM" ]]; then
    if [[ -t 0 ]]; then
        REALM=$("$LOGIN_BIN" realm)
    else
        REALM="cn"
        echo "（非交互 stdin，默认国内版 cn；可用 --realm=global 指定国际版）" >&2
    fi
fi
# global 时跳过 CN 签到、auth 文件写 realm=global（见下方签到分支）

echo "============================================================"
echo "  WorkBuddy OAuth 登录"
echo "============================================================"
echo ""

# 每次扫码使用私有的临时目录，避免另一个终端刚发的码替换当前 state。
LOGIN_TMP=$(mktemp -d)
trap 'rm -f -- "$LOGIN_TMP/wb2api-login-state.json"; rmdir -- "$LOGIN_TMP" 2>/dev/null || true' EXIT
login_step() {
    TMPDIR="$LOGIN_TMP" TMP="$LOGIN_TMP" TEMP="$LOGIN_TMP" "$LOGIN_BIN" "--realm=$REALM" "$1"
}
AUTH_URL=$(login_step url)

echo "请在浏览器中打开以下链接完成登录："
echo ""
echo "  $AUTH_URL"
echo ""

if command -v xclip &>/dev/null; then
    echo -n "$AUTH_URL" | xclip -selection clipboard 2>/dev/null && echo "(已复制到剪贴板)"
elif command -v xsel &>/dev/null; then
    echo -n "$AUTH_URL" | xsel --clipboard 2>/dev/null && echo "(已复制到剪贴板)"
fi

echo ""
read -rp "完成登录后按 y 继续: " ans
ans="${ans%$'\r'}"
if [[ "$ans" != "y" && "$ans" != "Y" ]]; then
    echo "已取消"
    exit 1
fi

echo ""
echo "正在获取 token..."

RESULT=$(login_step poll) || {
    echo ""
    echo "获取 token 失败。可能原因："
    echo "  - 登录还没完成就按了 y（重新运行 ./login.sh 再试）"
    echo "  - 登录页报错（把报错截图发出来排查）"
    exit 1
}

# 只接受本次 poll 输出的绝对秒数。不要在账号验证、落盘结束后再给 TTL 重新计时。
FIELDS=$(printf '%s' "$RESULT" | python3 -I -X utf8 -c '
import json, sys
try:
    grant = json.load(sys.stdin)
    keys = ("access_token", "refresh_token", "expires_at", "refresh_succeeded_at", "started_at_ns",
            "domain", "uid", "enterprise_id", "nickname", "realm")
    values = []
    for key in keys:
        value = grant[key]
        if type(value) is not (int if key in keys[2:5] else str) or any(ord(c) < 32 for c in str(value)):
            raise ValueError
        values.append(str(value))
    sys.stdout.buffer.write("\n".join(values).encode())
except (KeyError, TypeError, ValueError):
    sys.exit("登录回执无效，未保存凭证")
')
for field in TOKEN REFRESH EXPIRES_AT SUCCEEDED_AT STARTED_AT_NS DOMAIN USER_ID ENT_ID NICKNAME ISSUED_REALM; do
    IFS= read -r "$field"
done <<<"$FIELDS"
unset RESULT FIELDS

if [[ ! "$USER_ID" =~ ^[0-9A-Za-z_-]{1,80}$ || -z "$TOKEN" || "$ISSUED_REALM" != "$REALM" ]]; then
    echo "登录结果异常，未保存凭证" >&2
    exit 1
fi

# OAuth 返回字段一律通过环境变量传入 Python，并使用带引号 heredoc：
# 昵称/domain/token 等值可含引号或换行，不得拼进 Python 源码。

# ─── 落盘 auth 文件（与 internal/auth 读取格式一致）─────────────────
AUTH_FILE="$AUTH_DIR/workbuddy-${USER_ID}.json"
WB2A_LOGIN_TOKEN="$TOKEN" \
WB2A_LOGIN_REFRESH="$REFRESH" \
WB2A_LOGIN_EXPIRES_AT="$EXPIRES_AT" \
WB2A_LOGIN_SUCCEEDED_AT="$SUCCEEDED_AT" \
WB2A_LOGIN_STARTED_AT_NS="$STARTED_AT_NS" \
WB2A_LOGIN_DOMAIN="$DOMAIN" \
WB2A_LOGIN_USER_ID="$USER_ID" \
WB2A_LOGIN_ENT_ID="$ENT_ID" \
WB2A_LOGIN_NICKNAME="$NICKNAME" \
WB2A_LOGIN_REALM="$REALM" \
WB2A_LOGIN_AUTH_FILE="$AUTH_FILE" \
python3 -I -X utf8 - --checkin-after-save <<'PYEOF'
import json, os, sys, tempfile
import hashlib
import re
import stat
import time
from contextlib import contextmanager

uid = os.environ["WB2A_LOGIN_USER_ID"]
auth_file = os.environ["WB2A_LOGIN_AUTH_FILE"]
auth_dir = os.path.dirname(auth_file) or "."
if (not re.fullmatch(r"[0-9A-Za-z_-]{1,80}", uid)
        or os.path.basename(auth_file) != f"workbuddy-{uid}.json"
        or os.path.islink(auth_dir)):
    sys.exit("无法安全识别账号路径，未写入凭证")

# 与 Go 热加载和面板一致，重登更新原文件，不另建同 UID 副本。
def snapshot(path):
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 4 << 20:
        raise ValueError
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as f:
        if not os.path.samestat(info, os.fstat(f.fileno())):
            raise ValueError
        data = f.read((4 << 20) + 1)
    if len(data) > 4 << 20:
        raise ValueError
    return data

# 与 internal/auth.TryRefreshLock 和面板的 refresh_lock 使用相同的文件名、
# 同一字节范围。账号会原子替换，故只锁旁边的空文件，退出后不删除锁。
@contextmanager
def refresh_lock(path):
    name = os.path.basename(path).encode("utf-8").lower()
    if name.endswith(b".disabled"):
        name = name[:-len(b".disabled")]
    lock = os.path.join(auth_dir, ".wb-refresh-" + hashlib.sha256(name).hexdigest()[:24] + ".lock")
    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(lock, flags | os.O_CREAT | os.O_EXCL, 0o600)
        created = True
    except FileExistsError:
        previous = os.lstat(lock)
        if not stat.S_ISREG(previous.st_mode) or previous.st_size or previous.st_nlink != 1:
            raise ValueError
        fd = os.open(lock, flags)
        created = False
    try:
        opened = os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_size or opened.st_nlink != 1
                or (not created and not os.path.samestat(previous, opened))):
            raise ValueError
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

        def verify_lock():
            current = os.lstat(lock)
            if (not os.path.samestat(opened, current) or current.st_nlink != 1
                    or not stat.S_ISREG(current.st_mode) or current.st_size):
                raise ValueError

        verify_lock()
        if created and hasattr(os, "fchown") and os.geteuid() == 0:
            for candidate in (path, auth_dir):
                try:
                    owner = os.lstat(candidate)
                except FileNotFoundError:
                    continue
                if owner.st_uid and (stat.S_ISREG(owner.st_mode) or stat.S_ISDIR(owner.st_mode)):
                    os.fchown(fd, owner.st_uid, owner.st_gid)
                    break
        yield verify_lock
    finally:
        os.close(fd)

def unique_keys(pairs):
    if len({key.lower() for key, _ in pairs}) != len(pairs):
        raise ValueError
    return dict(pairs)

def locate_account():
    matches = []
    for entry in os.scandir(auth_dir):
        if not entry.name.startswith("workbuddy") or not entry.name.endswith((".json", ".json.disabled")):
            continue
        canonical = entry.name in (f"workbuddy-{uid}.json", f"workbuddy-{uid}.json.disabled")
        try:
            before = snapshot(entry.path)
            doc = json.loads(before, object_pairs_hook=unique_keys)
            if not isinstance(doc, dict):
                raise ValueError
        except (json.JSONDecodeError, UnicodeError):
            if canonical:
                raise
            continue
        account = doc.get("account", doc)
        identifiers = [value for obj in (doc, account, doc.get("auth")) if isinstance(obj, dict)
                       for key, value in obj.items() if key.lower().replace("_", "") in ("uid", "userid")]
        if uid not in identifiers and not canonical:
            continue
        if (not isinstance(account, dict) or account.get("uid") != uid
                or any(value != uid for value in identifiers)):
            raise ValueError
        matches.append((entry.path, before, doc))
    if len(matches) > 1:
        raise ValueError
    return matches[0] if matches else (auth_file, None, {})

def domain_realm(domain):
    if not domain:
        return ""
    if (not isinstance(domain, str) or len(domain) > 253 or not all(
            re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
            for label in domain.split("."))):
        raise ValueError
    host = "." + domain.lower()
    if host.endswith((".workbuddy.ai", ".codebuddy.ai")):
        return "global"
    if host.endswith((".workbuddy.cn", ".codebuddy.cn", ".copilot.tencent.com")):
        return "cn"
    return ""

def stamp(key):
    value = os.environ["WB2A_LOGIN_" + key]
    if not re.fullmatch(r"0|[1-9][0-9]{0,18}", value):
        raise ValueError
    return int(value)

def verify_grant():
    now = time.time_ns()
    if (not now - 900 * 10**9 <= started <= now
            or not started // 10**9 <= received <= now // 10**9
            or (expiry and not now // 10**9 < expiry < received + 10 * 365 * 86400)):
        raise ValueError

def merge_login(doc):
    account = doc.get("account", {})
    auth = doc.get("auth", {})
    if not isinstance(account, dict) or not isinstance(auth, dict):
        raise ValueError
    realm = os.environ["WB2A_LOGIN_REALM"]
    domain = os.environ["WB2A_LOGIN_DOMAIN"]
    enterprise = os.environ["WB2A_LOGIN_ENT_ID"]
    if realm not in ("cn", "global") or domain_realm(domain) not in ("", realm):
        raise ValueError
    if not re.fullmatch(r"[!-~]+", os.environ["WB2A_LOGIN_TOKEN"]):
        raise ValueError
    for key in ("WB2A_LOGIN_REFRESH", "WB2A_LOGIN_DOMAIN", "WB2A_LOGIN_ENT_ID"):
        if not re.fullmatch(r"[!-~]*", os.environ[key]):
            raise ValueError
    # 兼容扁平和嵌套文件。已有身份的所有别名都须一致，包括个人/企业边界。
    regions, enterprises = set(), set()
    fields = {"accesstoken", "refreshtoken", "expiresat", "expiresin", "domain",
              "realm", "uid", "userid", "enterpriseid", "nickname", "refreshsucceededat",
              "lastrefreshtime", "refreshedat", "refreshexpiresat", "refreshexpiresin"}
    for obj in (doc, account, auth):
        for key, value in list(obj.items()):
            name = key.lower().replace("_", "")
            if name in ("auth", "account") and key != name:
                raise ValueError
            if name == "realm" and value:
                regions.add(value)
            elif name == "domain":
                inferred = domain_realm(value)
                if inferred:
                    regions.add(inferred)
            elif name == "enterpriseid":
                enterprises.add(value)
            elif name in ("refreshsucceededat", "lastrefreshtime", "refreshedat"):
                if type(value) is not int or value < 0:
                    raise ValueError
                if value >= 10**12:
                    value //= 1000
                if value > started // 10**9:
                    raise ValueError
            if name in fields:
                del obj[key]
    if before is not None and ((regions or {"cn"}) != {realm} or (enterprises or {""}) != {enterprise}):
        raise ValueError
    account.update(uid=uid, enterpriseId=enterprise, nickname=os.environ["WB2A_LOGIN_NICKNAME"])
    auth.update(accessToken=os.environ["WB2A_LOGIN_TOKEN"],
                refreshToken=os.environ["WB2A_LOGIN_REFRESH"],
                expiresAt=expiry, domain=domain, realm=realm)
    doc.update(account=account, auth=auth, refresh_succeeded_at=received)

CONTAINER_UID = 10001
tmp_file = None
try:
    started = stamp("STARTED_AT_NS")
    received = stamp("SUCCEEDED_AT")
    expiry = stamp("EXPIRES_AT")
    verify_grant()
    auth_file, before, doc = locate_account()
    with refresh_lock(auth_file) as verify_lock:
        # 锁内再次确认文件身份。扫码期间已有续期、新授权或启停变更时保留较新状态。
        if locate_account()[:2] != (auth_file, before):
            raise ValueError
        original = None
        if before is not None:
            original = os.lstat(auth_file)
            if original.st_mtime_ns > started:
                raise ValueError
        merge_login(doc)
        payload = json.dumps(doc, ensure_ascii=False, indent=1, allow_nan=False).encode()
        if len(payload) > 4 << 20:
            raise ValueError
        fd, tmp_file = tempfile.mkstemp(prefix=".workbuddy-auth-", dir=auth_dir)
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
            written = os.fstat(f.fileno())
            if (written.st_nlink != 1 or not os.path.samestat(written, os.lstat(tmp_file))
                    or locate_account()[:2] != (auth_file, before)):
                raise ValueError
            if original is not None:
                current = os.lstat(auth_file)
                if (not os.path.samestat(original, current) or original.st_mtime_ns != current.st_mtime_ns
                        or original.st_uid != current.st_uid or original.st_gid != current.st_gid):
                    raise ValueError
                if hasattr(os, "fchown") and os.geteuid() == 0 and original.st_uid:
                    os.fchown(f.fileno(), original.st_uid, original.st_gid)
        if not os.path.samestat(written, os.lstat(tmp_file)) or snapshot(tmp_file) != payload:
            raise ValueError
        alternate = (auth_file[:-len(".disabled")] if auth_file.endswith(".disabled")
                     else auth_file + ".disabled")
        if os.path.lexists(alternate) or (before is None and os.path.lexists(auth_file)):
            raise ValueError
        if before is not None and snapshot(auth_file) != before:
            raise ValueError
        verify_grant()
        verify_lock()
        os.replace(tmp_file, auth_file)
        tmp_file = None
    # 权限检测：容器内 app(uid 10001) 需要读此文件
    st = os.stat(auth_file)
    if st.st_uid != CONTAINER_UID:
        print(f"\n⚠️  权限警告：{auth_file} 属主 uid={st.st_uid}，容器内 app(uid={CONTAINER_UID}) 可能读不到")
        print(f"    请执行：chown -R {CONTAINER_UID}:{CONTAINER_UID} ./auths")
        print(f"    或在容器内登录（属主自动正确）：docker compose exec -it wb2api bash -c './login.sh'\n")
except Exception:
    if tmp_file is not None:
        try:
            os.unlink(tmp_file)
        except FileNotFoundError:
            pass
    # 写入失败诊断：目录不可写时给出具体指引
    auth_dir = os.path.dirname(auth_file) or "."
    if not os.access(auth_dir, os.W_OK):
        print(f"\n❌ 写入失败：目录 {auth_dir} 不可写（权限不足）", file=sys.stderr)
        print(f"    请执行：chown -R {CONTAINER_UID}:{CONTAINER_UID} ./auths", file=sys.stderr)
        print(f"    或在容器内登录：docker compose exec -it wb2api bash -c './login.sh'\n", file=sys.stderr)
    sys.exit("凭证未保存。请检查授权时效、账号版本、企业、目录权限及是否有重复账号或并发续期。")
print(f"已保存（{'新增' if before is None else '更新'}）: {auth_file}")

# 先落盘。签到服务慢、无法确认或网络中断都不会丢失本次登录凭证。
def checkin_after_save():
    import urllib.request

    # 独立登录脚本不能替代账号线路或恢复已停用的调度任务。
    if (doc["auth"]["realm"] != "cn" or doc["account"]["enterpriseId"]
            or auth_file.endswith(".disabled") or doc.get("skip_tasks") or doc.get("proxy")):
        return "已跳过"

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    def distinct(pairs):
        obj = {k.lower(): v for k, v in pairs}
        if len(obj) != len(pairs):
            raise ValueError
        return obj

    opener = urllib.request.build_opener(NoRedirect())
    headers = {"Authorization": "Bearer " + doc["auth"]["accessToken"],
               "Content-Type": "application/json", "Accept": "application/json",
               "Cache-Control": "no-cache, no-store", "X-User-Id": uid}
    if doc["auth"]["domain"]:
        headers["X-Domain"] = doc["auth"]["domain"]

    def post(action):
        if snapshot(auth_file) != payload:
            raise ValueError
        req = urllib.request.Request("https://www.codebuddy.cn/v2/billing/meter/" + action,
                                     method="POST", data=b"{}", headers=headers)
        with opener.open(req, timeout=10) as response:
            if response.status != 200 or response.headers.get("Age", "0") != "0":
                raise ValueError
            raw = response.read((1 << 20) + 1)
            if len(raw) > 1 << 20:
                raise ValueError
        obj = json.loads(raw, object_pairs_hook=distinct)
        if (str(obj.get("code")) not in ("0", "200") or obj.get("error")
                or obj.get("success", True) is not True):
            raise ValueError
        return obj.get("data")

    state = post("checkin-activity-status")
    if not isinstance(state, dict) or state.get("error") or state.get("success", True) is not True:
        raise ValueError
    if state.get("active", True) is not True:
        return "活动未开放或无法确认，已跳过"
    flags = [state[k] for k in ("today_checked_in", "todaycheckedin") if k in state]
    if not flags or not isinstance(flags[0], bool) or any(v is not flags[0] for v in flags):
        raise ValueError
    if flags[0]:
        return "今日已签到"
    post("daily-checkin")
    return "成功"

if sys.argv[1:] == ["--checkin-after-save"]:
    try:
        print("签到:", checkin_after_save())
    except Exception:
        print("签到: 未能确认活动或签到结果，登录凭证已保存")
PYEOF

# ─── 国际版注册激活 + trial 领取（仅 global；token 已落盘，失败只提示不阻断）──────
#
# 根因（ANALYSIS-workbuddy-client-reverse.md）：新 global 账号需先完善注册地区
# （/login/register/user/complete）再调 register 接口激活 Trial，chat 才不报 14017。
# register/trial 均幂等。region required 时**不再提示开网页**——直接调
# scripts/global_region.py 逆向后端自动完善：拉地区列表 → 终端选项单 → 提交地区
# → 重新 register 验证。任何失败不回退登录结果（auth 文件已写好）。
if [[ "$REALM" == "global" ]]; then
WB2A_LOGIN_TOKEN="$TOKEN" \
WB2A_LOGIN_USER_ID="$USER_ID" \
python3 - <<'PYEOF'
import json, os, sys, urllib.request, urllib.error

# scripts/global_region.py 定位：仓库根 scripts/（host；login.sh 已 cd 到仓库根）或
# /app/scripts/（容器）。heredoc stdin 脚本无 __file__，用 cwd 定位。
sys.path.insert(0, os.path.join(os.getcwd(), "scripts"))
sys.path.insert(0, "/app/scripts")
try:
    import global_region as gr
except ImportError:
    gr = None
    print("注册地区: 未加载 global_region.py，跳过完善步骤")

GLOBAL_BASE = "https://www.workbuddy.ai"
ACCOUNT_UID = os.environ["WB2A_LOGIN_USER_ID"]
TOKEN = os.environ["WB2A_LOGIN_TOKEN"]


def _register_inline():
    """降级路径（global_region.py 缺失时）：仅 register 查询，无 region/trial。"""
    headers = {
        "Authorization": "Bearer " + TOKEN,
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-User-Id": ACCOUNT_UID,
        "Origin": GLOBAL_BASE,
        "Referer": GLOBAL_BASE + "/",
    }
    try:
        req = urllib.request.Request(
            GLOBAL_BASE + "/auth/realms/copilot/overseas/user/register?userId=" + ACCOUNT_UID,
            method="GET", headers=headers)
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read().decode() or "{}")
    except Exception as e:
        return {"_net_error": str(e)}


# 1) register 激活（幂等）：成功/已激活 → (True,False)；region 缺失 → (False,True)。
#    注意用 ACCOUNT_UID 而非 UID：UID 是 bash 只读内置变量，赋值/传址会得到 0。
needs_region = False
if gr is not None:
    okr, needs, msg = gr.activate_region(TOKEN, ACCOUNT_UID, base=GLOBAL_BASE)
    if okr:
        print("注册激活: 成功")
    elif needs:
        needs_region = True
        print("注册激活: 需完善注册地区")
    else:
        print("注册激活: 未完成（不阻断登录）")
else:
    r = _register_inline()
    if "_net_error" in r:
        print("注册激活: 网络失败（不阻断登录）")
    elif r.get("code") == 200:
        print("注册激活: 成功")
    else:
        print("注册激活: 未完成（不阻断登录）")

# 1b) 需完善地区 → 自动出选项单并提交（无需打开网页）。
if needs_region and gr is not None:
    try:
        ok, countries, msg = gr.fetch_countries(base=GLOBAL_BASE)
        if not ok:
            print("  拉取地区列表失败")
        else:
            # 检测当前地区（若已设置，直接复用，不出选项单）。
            _, cur_ios2, _, _ = gr.detect_region(TOKEN, base=GLOBAL_BASE)
            picked = None
            if cur_ios2:
                picked = next((c for c in countries if c["IOS2"] == cur_ios2), None)
                if picked:
                    print(f"  检测到当前地区: {picked['IOS2']} {picked['EnName']}，跳过选项单")
            if picked is None:
                picked = gr.interactive_menu(countries, cur_ios2,
                                             title="国际版账号需完善注册地区")
            if picked is None:
                print("  未选择地区，跳过完善（后续可重跑登录完善）")
            else:
                okc, msgc = gr.complete_flow(TOKEN, ACCOUNT_UID, pick=picked,
                                             call_register=False, base=GLOBAL_BASE)
                if okc:
                    print(f"  地区已完善: {picked['IOS2']} {picked['EnName']}（register 重新验证通过）")
                else:
                    print("  地区完善失败")
    except Exception:
        print("  自动完善地区异常（不阻断登录）")

# 2) trial 领取（幂等）：POST /billing/ide/trial；14051=已领过，不算失败。
if gr is not None:
    oktr, already, msgtr = gr.trial(TOKEN, base=GLOBAL_BASE)
    if oktr:
        suffix = "（已领取过）" if already else ""
        print(f"国际版 trial: 已激活，可以开始对话{suffix}")
    else:
        print("国际版 trial: 未完成（不阻断登录）")
else:
    headers = {
        "Authorization": "Bearer " + TOKEN,
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-User-Id": ACCOUNT_UID,
        "Origin": GLOBAL_BASE,
        "Referer": GLOBAL_BASE + "/",
    }
    try:
        req = urllib.request.Request(GLOBAL_BASE + "/billing/ide/trial", method="POST",
                                     data=b"{}", headers=headers)
        with urllib.request.urlopen(req, timeout=15) as r:
            trial = json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        try:
            trial = json.loads(e.read().decode() or "{}")
        except Exception:
            trial = {"_http_error": True, "code": e.code}
    except Exception as e:
        trial = {"_net_error": str(e)}

    if "_net_error" in trial:
        print("国际版 trial: 网络失败（不阻断登录）")
    elif trial.get("code") in (0, 14051, "0", "14051"):
        print("国际版 trial: 已激活，可以开始对话")
    else:
        print("国际版 trial: 未完成（不阻断登录）")
PYEOF
fi
echo ""
if docker ps --format '{{.Names}}' | grep -q "^${CONTAINER}$"; then
    echo "重启 $CONTAINER 加载新账号..."
    docker restart "$CONTAINER" >/dev/null
    sleep 2
    # API_KEY 从 config.json 读取（该变量在脚本中未定义，fallback 仅为占位，不会通过鉴权）
    API_KEY=$(python3 -c "import json; print(json.load(open('config.json')).get('api_key',''))" 2>/dev/null)
    COUNT=$(printf 'Authorization: Bearer %s\n' "${API_KEY:-test_key}" | curl -s http://127.0.0.1:7863/status -H @- 2>/dev/null | python3 -c "import json,sys; print(len(json.load(sys.stdin).get('accounts',[])))" 2>/dev/null || echo "?")
    echo "服务已重启，当前账号数: $COUNT"
else
    echo "容器 $CONTAINER 未运行，auth 文件已保存，下次启动自动加载"
fi

echo ""
echo "============================================================"
echo "  登录完成！"
echo "  UID: $USER_ID"
echo "  Realm: $REALM"
echo "  Nickname: ${NICKNAME:-（未获取到）}"
if [[ "$EXPIRES_AT" == "0" ]]; then
    echo "  有效期: 未提供"
else
    echo "  有效期: $(date -d "@$EXPIRES_AT" '+%Y-%m-%d %H:%M' 2>/dev/null || echo "$EXPIRES_AT")"
fi
echo "============================================================"
