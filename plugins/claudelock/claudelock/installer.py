"""One-shot installation: Claude Code, login startup, guard, Claude Desktop."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional

from . import autostart, desktop, integrations, util
from .config import Config
from .server import log_path, pid_path, read_pid


class InstallError(RuntimeError):
    pass


def _health(cfg: Config, timeout: float = 1.5) -> Optional[Dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(cfg.control_url + "/health", headers={"Accept": "application/json"})
    try:
        with opener.open(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8", "replace") or "{}")
    except urllib.error.HTTPError as exc:
        try:
            return json.loads(exc.read().decode("utf-8", "replace") or "{}")
        except (ValueError, OSError):
            return {"ok": False, "reason": "health HTTP %s" % exc.code}
    except (urllib.error.URLError, OSError, ValueError):
        return None


def wait_health(cfg: Config, timeout: float = 20.0) -> Optional[Dict[str, Any]]:
    """Wait until the guard has a real verdict (not merely 'verifying')."""
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = _health(cfg)
        if last is not None and last.get("state") not in (None, "verifying"):
            return last
        time.sleep(0.2)
    return last


def stop_guard(cfg: Optional[Config] = None, timeout: float = 8.0) -> bool:
    info = read_pid() or {}
    try:
        pid = int(info.get("pid"))
    except (TypeError, ValueError):
        return False
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return False
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not os.path.exists(pid_path()):
            return True
        time.sleep(0.1)
    return False


def spawn_guard(cfg: Config) -> Optional[int]:
    command = autostart.guard_command()
    env = dict(os.environ)
    env["CLAUDELOCK_HOME"] = util.home_dir()
    env["PYTHONIOENCODING"] = "utf-8"
    logfile = open(log_path(), "ab")
    kwargs: Dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": logfile,
        "stderr": subprocess.STDOUT,
        "env": env,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    try:
        process = subprocess.Popen(command, **kwargs)
        return process.pid
    except OSError as exc:
        raise InstallError("无法启动 guard：%s" % exc)
    finally:
        logfile.close()


def install(
    cfg: Config,
    config_path: str,
    *,
    desktop_enabled: bool = True,
    claude_code: bool = True,
    autostart_enabled: bool = True,
    force: bool = False,
    dry_run: bool = False,
) -> Dict[str, Any]:
    plan = {
        "claude_code": "配置 ~/.claude/settings.json（代理 env + PreToolUse hook）",
        "autostart": "登录时自动启动 guard（macOS LaunchAgent / Windows Run 键）",
        "guard": "立即启动 guard 并等待出口校验",
        "desktop": "把系统 HTTP/HTTPS 代理指向 %s（Claude Desktop）" % cfg.proxy_url,
    }
    if dry_run:
        return {"dry_run": True, "plan": plan}

    result: Dict[str, Any] = {"dry_run": False, "plan": plan, "warnings": []}
    if claude_code:
        result["claude_code"] = integrations.install(cfg, apply=True, force=force)

    stop_guard(cfg)
    if autostart_enabled:
        try:
            result["autostart"] = autostart.install()
        except Exception as exc:  # noqa: BLE001 - fall back to a plain background spawn
            result["warnings"].append("开机启动安装失败（%s），本次仍会启动 guard" % exc)
    health = wait_health(cfg, timeout=15)
    if health is None:
        spawn_guard(cfg)
        health = wait_health(cfg, timeout=15)
    if health is None:
        result["guard"] = {"ok": False, "reason": "guard 未在 15 秒内就绪"}
        result["guard_error"] = "guard 未能启动，请查看 ~/.claudelock/guard.log"
    else:
        result["guard"] = health

    if desktop_enabled:
        if result["guard"].get("ok"):
            try:
                result["desktop"] = desktop.enable(cfg)
            except Exception as exc:  # noqa: BLE001 - keep the rest installed
                result["desktop_error"] = str(exc)
                result["warnings"].append("系统代理未设置：%s" % exc)
        else:
            result["desktop_skipped"] = "当前网络未通过校验，未修改系统代理"
            result["warnings"].append("系统代理未修改：%s" % (result["guard"].get("reason") or "guard 未就绪"))
    return result


def uninstall(
    cfg: Optional[Config],
    *,
    desktop_enabled: bool = True,
    claude_code: bool = True,
    autostart_enabled: bool = True,
    purge: bool = False,
    dry_run: bool = False,
) -> Dict[str, Any]:
    plan = {
        "autostart": "移除登录启动项",
        "guard": "停止 guard",
        "desktop": "恢复系统代理原始设置",
        "claude_code": "移除 ~/.claude/settings.json 中的 ClaudeLock 配置",
    }
    if dry_run:
        return {"dry_run": True, "plan": plan}
    result: Dict[str, Any] = {"dry_run": False, "plan": plan, "warnings": []}
    if autostart_enabled:
        try:
            result["autostart"] = autostart.uninstall()
        except Exception as exc:  # noqa: BLE001
            result["warnings"].append("移除启动项失败：%s" % exc)
    if desktop_enabled and cfg is not None:
        try:
            result["desktop"] = desktop.disable(cfg)
        except Exception as exc:  # noqa: BLE001
            result["warnings"].append("恢复系统代理失败：%s" % exc)
    stop_guard(cfg)
    if claude_code:
        try:
            result["claude_code"] = integrations.uninstall(apply=True, cfg=cfg, purge=purge)
        except Exception as exc:  # noqa: BLE001
            result["warnings"].append("移除 Claude Code 配置失败：%s" % exc)
    return result
