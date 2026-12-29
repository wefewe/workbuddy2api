#!/usr/bin/env python3
"""一次性积分任务脚本的共享函数库.

与 probe_active.py 同风格：从 auths/ 读账号凭证，封装 growth 域 / report 域
请求，供 task_*.py 复用。全部默认 dry-run（写动作由调用脚本显式 --yes 放行）。

端点权威来源（Go 代码实测 + 本次实测确认）：
  - chat 域（copilot.tencent.com）：growth / tasks / streak / chat/completions
  - billing 域（www.codebuddy.cn）：/v2/report
  - accept : POST /v2/activity/growth/tasks/accept  {"task_codes":[code]}
  - claim  : POST /activity/growth/tasks/{task_code}/claim（请求失败不换域重发）
  - Buddy 协议确认和领养仅由本人在官方服务中操作。
"""
import json, os, time, glob, urllib.request, urllib.error
import random
import re
import urllib.parse
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache

WB_ACTIVITY_API = 2


def _resolve_auths_dir() -> str:
    """解析 auths 凭证目录：WB2A_AUTHS > WB2A_AUTH_DIR > 仓库根 auths/ > /root/workbuddy2api/auths。

    env 显式覆盖最优先；本地仓库 auths/ 按 __file__ 自定位（脚本位于 scripts/ 下，
    仓库根为其上两级），非 Linux 部署（auth 不在 /root/workbuddy2api）自动回落
    本地 auths/；兜底保持 Linux 服务器行为不变。
    """
    env = os.environ.get("WB2A_AUTHS") or os.environ.get("WB2A_AUTH_DIR")
    if env:
        return env
    local = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "auths")
    if os.path.isdir(local):
        return local
    return "/root/workbuddy2api/auths"


AUTHS = _resolve_auths_dir()
CHAT_BASE = "https://copilot.tencent.com"   # growth / tasks / streak / chat
BILL_BASE = "https://www.codebuddy.cn"      # report / billing

# growth 域常量（travel.go / report.go 与本次实测对齐）
PATH_LIST_TASKS     = "/v2/activity/growth/tasks"
PATH_ACCEPT_TASKS   = "/v2/activity/growth/tasks/accept"
PATH_CLAIM_REWARD   = "/activity/growth/tasks"   # + "/{code}/claim"（M15 chat 域实测口径）
PATH_STREAK         = "/activity/growth/streak"
PATH_REPORT         = "/v2/report"
PATH_CHAT           = "/v2/chat/completions"

CLIENT_UA = "CLI/2.63.2 CodeBuddy/2.63.2"


def load_auth(uid_or_file: str) -> dict:
    """从 auths/ 加载账号凭证，uid_or_file 为 uid 前缀或 auths 文件名。

    仅允许唯一匹配的启用文件。任务开始后在发请求前重读，防止排队期间
    账号被停用、换号或重新登录后继续使用旧的凭证。
    """
    if os.path.sep in uid_or_file or uid_or_file.endswith(".json"):
        p = os.path.abspath(os.path.join(AUTHS, uid_or_file))
        if (os.path.dirname(p) != os.path.abspath(AUTHS)
                or not os.path.basename(p).startswith("workbuddy")):
            raise SystemExit("请使用账号目录中已启用的账号文件")
    else:
        hits = glob.glob(os.path.join(glob.escape(AUTHS),
                                      f"workbuddy-{glob.escape(uid_or_file)}*.json"))
        if len(hits) != 1:
            raise SystemExit("账号不存在或匹配到多个文件，请指定完整的账号文件名")
        p = hits[0]
    try:
        if (not p.endswith(".json") or os.path.islink(p) or not os.path.isfile(p)
                or os.path.lexists(p + ".disabled")):
            raise ValueError()
        with open(p, encoding="utf-8") as source:
            d = json.load(source)
        a, acc = d["auth"], d["account"]
        token, uid = a["accessToken"], acc["uid"]
        if not all(isinstance(value, str) and value.strip() for value in (token, uid)):
            raise ValueError()
        if d.get("skip_tasks", False) is not False:
            raise SystemExit("该账号已关闭成长任务，已跳过。可在面板重新开启后手动执行")
        proxy = str(d.get("proxy") or "").strip()
        if proxy != "__direct__" and (proxy or os.environ.get("WB_ACTIVITY_PROXY_REQUIRED") == "1"):
            raise SystemExit("任务脚本暂不支持已配置的代理线路，已暂停，未改用直连")
        expiry = a.get("expiresAt")
        if type(expiry) is int and expiry >= 10**12:
            expiry //= 1000
        if expiry is not None and (type(expiry) is not int or not 0 <= expiry <= 253402300799
                                   or 0 < expiry <= time.time()):
            raise SystemExit("无法确认访问令牌有效，请先在面板检查登录状态")
        # 遇到冲突，以更严格的非国内版标识为准，不能把国际版凭证发送到国内。
        if auth_is_global(d) or auth_is_global(a):
            raise SystemExit("国际版或版本未知，不适用国内成长任务")
        return {"token": token, "domain": a.get("domain") or "",
                "uid": uid, "nick": acc.get("nickname", ""),
                "file": os.path.basename(p), "realm": a.get("realm") or d.get("realm") or "",
                "_source": os.path.abspath(p), "_direct": proxy == "__direct__"}
    except (KeyError, OSError, TypeError, ValueError, AttributeError) as exc:
        raise SystemExit("账号文件不可用或已停用，已跳过") from exc


def auth_is_global(auth: dict) -> bool:
    """国际版或无法确认版本时禁止调用国内任务接口。"""
    if str(auth.get("realm") or "").strip().lower() not in ("", "cn"):
        return True
    domain = str(auth.get("domain") or "").strip()
    if not domain:
        return False
    try:
        parts = urllib.parse.urlsplit(domain if "://" in domain else "//" + domain)
        host = (parts.hostname or "").lower().rstrip(".")
        return not host or host == "workbuddy.ai" or host.endswith(".workbuddy.ai")
    except ValueError:
        return True


class TaskStopped(RuntimeError):
    """账号或服务端状态发生变化，当前账号不再出站。"""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@lru_cache(maxsize=2)
def _task_opener(direct):
    if direct:
        return urllib.request.build_opener(_NoRedirect(), urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(_NoRedirect())


_active = ContextVar("task_account", default=None)


@contextmanager
def task_scope(auth):
    handle = _active.set(auth)
    try:
        yield
    finally:
        _active.reset(handle)


def check_account(auth):
    if not auth:
        return
    if auth.get("_task_stopped") or auth.get("skip_tasks") or auth_is_global(auth):
        raise TaskStopped("当前账号不可执行国内成长任务")
    if not auth.get("_direct") and os.environ.get("WB_ACTIVITY_PROXY_REQUIRED") == "1":
        raise TaskStopped("任务脚本暂不支持已配置的代理线路，已暂停，未改用直连")
    if auth.get("_source"):
        try:
            current = load_auth(auth["_source"])
        except SystemExit as exc:
            raise TaskStopped("账号已停用或不可用，请在面板确认") from exc
        keys = ("uid", "token", "realm", "domain", "_direct")
        if any(auth.get(key) != current.get(key) for key in keys):
            raise TaskStopped("账号已变更，请重新读取后再试")


def success(result):
    return isinstance(result, dict) and type(result.get("code")) is int and result["code"] == 0


def stop_on_rejection(status, result, auth=None):
    account = auth or _active.get()
    values = [result]
    if isinstance(result, dict):
        values.extend(result.get(k) for k in ("data", "error", "extError"))
    codes = {str(value.get("code")).lower() for value in values if isinstance(value, dict)}
    revoked = any(isinstance(value, dict) and value.get("externalRevocation") is True
                  for value in values)
    denied = {"401", "403", "429", "40100", "11140", "12153", "invalid_grant", "session_dead",
              "token_revoked", "token_expired", "expired_token", "invalid_token", "auth_rejected",
              "unauthorized", "account_restricted", "soft_rate", "rate_limited"}
    if status in (401, 403, 429, 503) or 300 <= status < 400 or revoked or codes & denied:
        if account:
            account["_task_stopped"] = True
        raise TaskStopped("服务端拒绝、限流或重定向，已停止本账号的任务")


def accepted(result, code):
    """只有与本次请求对应的唯一成功回执才算接取。"""
    if not success(result) or not isinstance(result.get("data"), dict):
        return False
    results = result["data"].get("results")
    return (isinstance(results, list) and len(results) == 1 and isinstance(results[0], dict)
            and results[0].get("task_code", code) == code and results[0].get("status") == "accepted")


def report_ok(status, code):
    if status != 200 or type(code) is not int or code != 0:
        account = _active.get()
        if account:
            account["_task_stopped"] = True
        raise TaskStopped("活动操作未确认成功，已停止本账号的任务")


def open_task_request(req, timeout, auth=None):
    """仅向任务的 HTTPS 服务发送凭证，不跟随任何重定向。"""
    account = _active.get() or auth
    check_account(account)
    if req.get_header("Authorization") is None:
        allowed = {"acc-1258344699.cos.accelerate.myqcloud.com", "static.workbuddy.cn"}
    else:
        allowed = {"copilot.tencent.com", "www.codebuddy.cn", "www.workbuddy.cn", "open.workbuddy.cn"}
        if account and req.get_header("Authorization") != "Bearer " + account["token"]:
            raise TaskStopped("任务账号已变更")
    if req.type != "https" or req.host not in allowed:
        raise TaskStopped("任务请求地址不受支持")
    # 面板显式关闭代理时，不能被系统环境或注册表中的代理覆盖。
    direct = bool(account and account.get("_direct")) or os.environ.get("WB_ACTIVITY_PROXY_REQUIRED") == "0"
    try:
        return _task_opener(direct).open(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        try:
            stop_on_rejection(exc.code, {}, account)
        except TaskStopped:
            exc.close()
            raise
        raise


def chat_base(auth: dict) -> str:
    return auth.get("chat_base") or CHAT_BASE


def billing_base(auth: dict) -> str:
    return auth.get("billing_base") or BILL_BASE


def _headers(auth: dict) -> dict:
    if auth is not _active.get():
        check_account(auth)
    hdr = {"Authorization": "Bearer " + auth["token"],
           "Accept": "application/json",
           "Content-Type": "application/json",
           "User-Agent": CLIENT_UA,
           "Origin": "https://www.codebuddy.cn",
           "Referer": "https://www.codebuddy.cn/"}
    if auth.get("uid"):
        hdr["X-User-Id"] = auth["uid"]
    if auth.get("domain"):
        hdr["X-Domain"] = auth["domain"]
    return hdr


def _request(auth, method, base, path, body=None, headers=None, timeout=30):
    if not path.startswith("/") or path.startswith("//"):
        raise TaskStopped("任务路径无效")
    url = base + path
    hdr = _headers(auth)
    if headers:
        hdr.update(headers)
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=hdr, method=method)
    try:
        with open_task_request(req, timeout=timeout, auth=auth) as r:
            status = r.status
            result = json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        status = e.code
        try:
            with e:
                result = json.loads(e.read().decode("utf-8", "replace"))
        except (OSError, ValueError):
            result = {}
    except TaskStopped:
        raise
    except Exception as e:
        return -1, {"err": type(e).__name__}
    stop_on_rejection(status, result, auth)
    return status, result


def do_get(auth, base, path, headers=None) -> tuple:
    """GET 读请求，返回 (status, dict)。"""
    return _request(auth, "GET", base, path, None, headers)


def do_post(auth, base, path, body, headers=None) -> tuple:
    """POST 写请求，返回 (status, dict)。body 为 dict。"""
    status, result = _request(auth, "POST", base, path, body, headers)
    if path == PATH_REPORT:
        report_ok(status, result.get("code") if isinstance(result, dict) else None)
    return status, result


def valid_task_code(code):
    return (isinstance(code, str) and ".." not in code
            and re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}", code) is not None)


def list_tasks(auth, headers=None) -> list:
    """只接受有效的任务列表。错误信封中可能仍有旧的 data，不能据此写入。"""
    st, d = do_get(auth, chat_base(auth), PATH_LIST_TASKS, headers=headers)
    data = d.get("data") if isinstance(d, dict) else None
    tasks = data.get("tasks") if isinstance(data, dict) else None
    if (st != 200 or not isinstance(tasks, list) or not success(d)
            or data.get("in_period", True) is not True
            or data.get("enabled", True) is not True):
        raise RuntimeError(f"无法确认成长任务状态，http={st}")
    seen = set()
    for task in tasks:
        code = task.get("task_code") if isinstance(task, dict) else None
        if not valid_task_code(code) or code in seen:
            raise RuntimeError("任务列表格式无效")
        seen.add(code)
    return tasks


def task_status(auth, task_code) -> dict | None:
    """查单个任务当前状态；找不到返回 None。"""
    for t in list_tasks(auth):
        if t.get("task_code") == task_code:
            return t
    return None


def accept_tasks(auth, task_codes) -> tuple:
    """POST accept 任务（not_accepted → accepted）。返回 (status, resp)。"""
    if any(not valid_task_code(code) for code in task_codes):
        raise TaskStopped("任务编码无效")
    if "first_buddy" in task_codes:
        raise TaskStopped("请本人在官方服务中确认协议并领养 Buddy")
    return do_post(auth, chat_base(auth), PATH_ACCEPT_TASKS,
                   {"task_codes": task_codes})


def get_streak(auth) -> int:
    """GET /activity/growth/streak 连登天数（只读 oracle）。失败返回 -1 记日志。"""
    st, d = do_get(auth, chat_base(auth), PATH_STREAK)
    if st != 200:
        return -1
    return (d.get("data", {}).get("streak", {}) or {}).get("days", 0)


def claim_reward(auth, task_code, web_fallback=False, headers=None) -> tuple:
    """只请求当前任务接口一次。兼容旧参数，不允许拒绝后切换到其它域名。"""
    if not valid_task_code(task_code):
        raise TaskStopped("任务编码无效")
    if task_code == "first_buddy":
        raise TaskStopped("请本人在官方服务中确认协议并领养 Buddy")
    return do_post(auth, chat_base(auth), f"{PATH_CLAIM_REWARD}/{task_code}/claim",
                   None, headers=headers)


def chat_event(auth, conversation_id=None, model_id="deepseek-v4-flash",
               model_name="DeepSeek V4 Flash", mode="craft"):
    """客户端 chat_request_send 事件完整形状（照抄 report.go / probe_active.py）。

    必须带 userId（=账号 uid），缺失则服务端 200 但静默丢弃。
    model_id/name 可换（如 GLM-5.2），供 model_chat 对齐实际模型。
    """
    now = int(time.time() * 1000)
    cid = conversation_id or f"task-{now}"
    return {"eventCode": "chat_request_send", "timestamp": now, "reportDelay": 0,
            "mode": mode, "conversationId": cid, "requestId": cid,
            "inputLength": 12, "requestModelId": model_id,
            "requestModelName": model_name, "isPlan": False,
            "isAutoExecuteTerminal": False, "isAutoModify": False,
            "codebaseEnable": False, "maxToken": 0, "maxSteps": 0, "temperature": 0,
            "maxRetries": 0, "mentionContexts": [], "knowledgeId": [],
            "knowledgeName": [], "codebaseId": "", "mentionContextCount": 0,
            "command": "", "expertId": "", "recommendId": "", "skillId": "",
            "skillCount": 0, "totalCount": 0, "fileUri": "", "presentAt": now,
            "traceId": "", "rootRequestId": cid, "parentConversationId": cid,
            "agentName": "default", "agentType": "conversation", "userId": auth["uid"]}


def report_activity(auth, count=1, gap=1.05, model_id="deepseek-v4-flash",
                    model_name="DeepSeek V4 Flash", mode="craft") -> list:
    """向 {billing}/v2/report 上报 count 条 chat_request_send。

    每次间隔 >= gap 秒（默认 1.05，匹配 probe_active.py 的同接口限速口径）。
    返回 [(status, code), ...] 汇总。
    """
    out = []
    for i in range(count):
        ev = chat_event(auth, model_id=model_id, model_name=model_name, mode=mode)
        st, r = do_post(auth, billing_base(auth), PATH_REPORT, [ev])
        out.append((st, r.get("code") if isinstance(r, dict) else None))
        if i < count - 1:
            time.sleep(gap)
    return out


def chat_completion(auth, model_id="glm-5.2", prompt="hi", max_tokens=32,
                    timeout=60, extra_var=None) -> tuple:
    """POST {chat}/v2/chat/completions 真实对话一次（stream:true）。

    服务端强制流式（payload.go 同款口径），这里逐行读 SSE 直到 done。
    返回 (status, first_content)。用于 Model_chat_GLM5.2 的“真实对话一次”。

    extra_var（可选）：顶层 extra_vars 覆盖/新增字段（如 growthEvent），
    模拟桌面端 requestOptions.providerData 的透传形状。
    """
    body = {"model": model_id, "messages": [{"role": "user", "content": prompt}],
            "stream": True, "max_tokens": max_tokens}
    if extra_var:
        body["extra_vars"] = {**(body.get("extra_vars") or {}), **extra_var}
    hdr = {"Accept": "text/event-stream"}  # SSE
    url = chat_base(auth) + PATH_CHAT
    req_headers = _headers(auth)
    req_headers.update(hdr)
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                 headers=req_headers, method="POST")
    first = ""
    try:
        with open_task_request(req, timeout=timeout, auth=auth) as r:
            status = r.status
            for raw in r:
                line = raw.decode("utf-8", "replace")
                if line.startswith("data: "):
                    payload = line[6:].strip()
                    if payload in ("[DONE]", ""):
                        continue
                    try:
                        obj = json.loads(payload)
                        delta = (obj.get("choices") or [{}])[0].get("delta") or {}
                        content = delta.get("content") or ""
                        if content and not first:
                            first = content
                    except Exception:
                        pass
            return status, first
    except urllib.error.HTTPError as e:
        e.close()
        return e.code, "对话服务未接受请求"
    except TaskStopped:
        raise
    except Exception as e:
        return -1, type(e).__name__

class AccountSpacing:
    """Delay between eligible accounts; the first account runs immediately."""
    def __init__(self, minimum=0, maximum=0):
        if not 0 <= minimum <= maximum <= 600:
            raise ValueError("account delays require 0 <= min <= max <= 600 seconds")
        self.minimum, self.maximum = minimum, maximum
        self.started = False

    def wait(self):
        if self.started and self.maximum > 0:
            delay = random.SystemRandom().uniform(self.minimum, self.maximum)
            print(f"account spacing: waiting {delay:.1f}s", flush=True)
            time.sleep(delay)
        self.started = True


def add_account_spacing_arguments(parser):
    parser.add_argument("--account-delay-min", type=int, default=0,
                        help="Minimum delay between accounts in seconds (default 0)")
    parser.add_argument("--account-delay-max", type=int, default=0,
                        help="Maximum randomized account delay in seconds (0 disables)")


def account_spacing_from_args(args, parser):
    try:
        return AccountSpacing(args.account_delay_min, args.account_delay_max)
    except ValueError as exc:
        parser.error(str(exc))
