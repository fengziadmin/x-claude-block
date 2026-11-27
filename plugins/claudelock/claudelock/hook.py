"""Claude Code PreToolUse hook.

This is the "plugin" half of the lock, and it has two jobs:

1. **Transport check** - if Claude Code was not started through the proxy
   (``HTTPS_PROXY`` missing or pointing somewhere else), network-capable tools
   are denied: a request that would bypass the guard must not leave the box.
2. **Guard check** - ask the local guard ``/health``.  Any state other than
   ``ok`` (blocked / verifying / stale / paused / disarmed / unreachable) denies
   network-capable tools.

It also catches the obvious proxy-bypass flags in Bash commands
(``--noproxy``, ``--proxy``, clearing ``HTTPS_PROXY``, raw sockets ...).

The hook is best-effort defence in depth.  The proxy is the actual enforcement
point for Claude's model traffic; a hook cannot see the API call itself.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

from . import history, util
from .config import Config, ConfigError

HEALTH_TIMEOUT = 2.0

DEFAULT_HOOK_CONFIG: Dict[str, Any] = {
    "enabled": True,
    "fail_open": False,
    "require_proxy_env": True,
    "guard_tools": ["Bash", "PowerShell", "WebFetch", "WebSearch"],
    "include_mcp": False,
    "strict_bash": False,
}

# Commands that can move bytes off the machine from a shell.
NETWORK_BASH = re.compile(
    r"(^|[\s;&|()`])(curl|wget|http|https|nc|ncat|netcat|telnet|socat|ssh|scp|sftp|rsync|"
    r"ftp|tftp|git\s+(push|pull|fetch|clone|remote\s+update)|gh\s+|docker\s+push|"
    r"npm\s+(publish|install|i\s)|pnpm\s+(publish|add|install)|yarn\s+(add|install)|"
    r"pip3?\s+install|uv\s+pip|gem\s+install|brew\s+(install|update)|"
    r"python3?\s+-c|node\s+-e|ruby\s+-e|perl\s+-e|osascript)([\s;&|()`]|$)",
    re.IGNORECASE,
)

BYPASS_PATTERNS: List[tuple] = [
    (re.compile(r"--no-?proxy", re.I), "使用了 --noproxy/--no-proxy（绕过代理）"),
    (re.compile(r"(curl|wget)[^\n]*--proxy\b", re.I), "显式指定了另一个代理（--proxy）"),
    (re.compile(r"(curl|wget)[^\n]*\s-x\s*\S+", re.I), "显式指定了另一个代理（-x）"),
    (re.compile(r"curl[^\n]*?--interface", re.I), "curl --interface 绕过代理绑定网卡"),
    (re.compile(r"unset\s+(-f\s+)?(HTTPS?_PROXY|ALL_PROXY|NO_PROXY)", re.I), "清除了代理环境变量（unset）"),
    (re.compile(r"env\s+(-u|--unset)\s+(HTTPS?_PROXY|ALL_PROXY|NO_PROXY)", re.I), "清除了代理环境变量（env -u）"),
    (re.compile(r"(HTTPS?_PROXY|ALL_PROXY|NO_PROXY)\s*=\s*(\"\"|'')"), "把代理环境变量置空"),
    (re.compile(r"(HTTPS?_PROXY|ALL_PROXY|NO_PROXY)\s*=\s*(?=$|[\s;&|])", re.I), "把代理环境变量置空"),
    (re.compile(r"NO_PROXY\s*=\s*['\"]?\*", re.I), "NO_PROXY=* 让所有请求绕过代理"),
    (re.compile(r"git\b[^\n]*-c\s+http\.proxy=", re.I), "git -c http.proxy= 绕过代理"),
]

RAW_SOCKET = re.compile(r"(^|[\s;&|()])(nc|ncat|netcat|telnet|socat)([\s;&|()]|$)", re.I)


class HookDecision:
    def __init__(self, allow: bool, reason: str = "", code: str = "deny", history_reason: Optional[str] = None):
        self.allow = allow
        self.reason = reason
        self.code = code
        self.history_reason = history_reason or reason

    def to_json(self) -> str:
        if self.allow:
            # No output + exit 0 = defer to the normal permission flow.
            return ""
        return json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": self.reason,
                }
            },
            ensure_ascii=False,
        )


def hook_config_path() -> str:
    return os.path.join(util.home_dir(), "hook.json")


def load_hook_config() -> Dict[str, Any]:
    config = dict(DEFAULT_HOOK_CONFIG)
    data = util.read_json(hook_config_path(), {}) or {}
    if isinstance(data, dict):
        for key in DEFAULT_HOOK_CONFIG:
            if key in data:
                config[key] = data[key]
    return config


def guard_config() -> Optional[Config]:
    try:
        return Config.load(os.environ.get("CLAUDELOCK_CONFIG"), create=False)
    except (ConfigError, OSError):
        return None


def control_url() -> str:
    explicit = os.environ.get("CLAUDELOCK_CONTROL_URL")
    if explicit:
        return explicit.rstrip("/")
    cfg = guard_config()
    if cfg:
        return cfg.control_url
    return "http://127.0.0.1:8788"


def fetch_health() -> Dict[str, Any]:
    url = control_url() + "/health"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with opener.open(request, timeout=HEALTH_TIMEOUT) as response:
            return json.loads(response.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        try:
            health = json.loads(exc.read().decode("utf-8", "replace"))
            health["ok"] = False
            return health
        except (ValueError, OSError):
            return {"ok": False, "state": "unreachable", "reason": "health HTTP %s" % exc.code}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"ok": False, "state": "unreachable", "reason": "无法连接 guard: %s" % exc}


def _normalize_proxy(value: str) -> str:
    value = value.strip().lower()
    if value and "://" not in value:
        value = "http://" + value
    return value.rstrip("/")


def decide(tool: str, tool_input: Dict[str, Any], hook_cfg: Dict[str, Any]) -> HookDecision:
    if not hook_cfg.get("enabled", True):
        return HookDecision(True)

    guarded = set(hook_cfg.get("guard_tools") or [])
    if hook_cfg.get("include_mcp") and tool.startswith("mcp__"):
        guarded.add(tool)
    if tool not in guarded:
        return HookDecision(True)

    command = ""
    if tool in ("Bash", "PowerShell"):
        command = str(tool_input.get("command") or "")

    if tool == "PowerShell" and re.search(r"(?i)(?:^|\s)-(?:NoProxy|Proxy)(?:\s|:|$)", command):
        return HookDecision(False, "ClaudeLock 拦截：PowerShell 指定了代理覆盖参数。")

    # 1) explicit bypass flags / raw sockets
    for pattern, message in BYPASS_PATTERNS:
        if pattern.search(command):
            return HookDecision(False, "ClaudeLock 拦截：%s。所有外发必须经过 127.0.0.1 上的锁定代理。" % message)
    if RAW_SOCKET.search(command):
        return HookDecision(
            False,
            "ClaudeLock 拦截：检测到原始网络工具（nc/telnet/socat），无法保证走锁定代理。",
        )
    # 2) is this Bash command even network-capable?
    networkish = bool(NETWORK_BASH.search(command)) if tool == "Bash" else True
    if tool == "Bash" and hook_cfg.get("strict_bash"):
        networkish = True
    if tool == "Bash" and not networkish:
        return HookDecision(True)

    # 3) transport: Claude must have been launched through the proxy
    cfg = guard_config()
    if hook_cfg.get("require_proxy_env", True):
        if cfg is None:
            return HookDecision(False, "ClaudeLock 无法读取 guard 配置，无法确认代理地址。请检查配置并启动 guard。")
        env_proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or ""
        if _normalize_proxy(env_proxy) != _normalize_proxy(cfg.proxy_url):
            return HookDecision(
                False,
                "ClaudeLock 拦截：Claude Code 未通过锁定代理启动（HTTPS_PROXY 应为 %s）。"
                "请用 claudelock launch 或 claude-locked 启动。" % cfg.proxy_url,
            )

    # 4) guard verdict
    health = fetch_health()
    if health.get("ok") is not True:
        if hook_cfg.get("fail_open"):
            return HookDecision(True)
        reason = health.get("reason") or "网络未通过锁定校验"
        return HookDecision(
            False,
            "ClaudeLock 阻断了本次工具调用：%s。当前状态=%s，出口=%s。"
            % (reason, health.get("state") or "unknown", json.dumps(health.get("egress") or {}, ensure_ascii=False)),
            history_reason=str(reason),
        )
    return HookDecision(True)


def _read_payload() -> Dict[str, Any]:
    raw = sys.stdin.read()
    if not raw.strip():
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    explain = "--explain" in argv
    tool = "未知工具"
    payload: Dict[str, Any] = {}
    try:
        payload = _read_payload()
        tool = payload.get("tool_name")
        if not isinstance(tool, str) or not tool:
            raise ValueError("缺少工具名称")
        tool_input = payload.get("tool_input")
        if not isinstance(tool_input, dict):
            tool_input = {}
        hook_cfg = load_hook_config()
        decision = decide(tool, tool_input, hook_cfg)
    except Exception as exc:  # noqa: BLE001 - fail closed on hook bugs
        decision = HookDecision(
            False, "ClaudeLock hook 内部异常（fail-closed）: %s: %s" % (type(exc).__name__, exc),
            history_reason="钩子执行异常，已拒绝工具调用",
        )
    if explain:
        sys.stderr.write(
            json.dumps(
                {
                    "allow": decision.allow,
                    "reason": decision.reason,
                    "tool": payload.get("tool_name"),
                },
                ensure_ascii=False,
            )
            + "\n"
        )
    if not decision.allow:
        history.record("hook", tool if isinstance(tool, str) and tool else "未知工具", decision.history_reason)
        sys.stderr.write("ClaudeLock hook: " + decision.reason + "\n")
        sys.stdout.write(decision.to_json() + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
