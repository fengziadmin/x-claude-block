"""Start the guard automatically at login (macOS LaunchAgent / Windows Run key)."""

from __future__ import annotations

import os
import plistlib
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import util

LABEL = "com.claudelock.guard"
WINDOWS_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
WINDOWS_VALUE = "ClaudeLock"


class AutostartError(RuntimeError):
    pass


def supported() -> bool:
    return sys.platform in ("darwin", "win32")


def entry_path() -> Optional[str]:
    candidate = Path(__file__).resolve().parents[1] / "entry.py"
    return str(candidate) if candidate.exists() else None


def guard_command() -> List[str]:
    entry = entry_path()
    if entry:
        return [sys.executable, "-I", entry, "run"]
    return [sys.executable, "-m", "claudelock", "run"]


def plist_path() -> str:
    return os.path.expanduser("~/Library/LaunchAgents/%s.plist" % LABEL)


def _launchctl(*args: str, check: bool = False) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            ["launchctl", *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError as exc:
        raise AutostartError("无法运行 launchctl：%s" % exc)


def _macos_install() -> Dict[str, Any]:
    path = plist_path()
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    payload = {
        "Label": LABEL,
        "ProgramArguments": guard_command(),
        "EnvironmentVariables": {
            "CLAUDELOCK_HOME": util.home_dir(),
            "PYTHONIOENCODING": "utf-8",
        },
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ProcessType": "Background",
        "StandardOutPath": os.path.join(util.home_dir(), "guard.out.log"),
        "StandardErrorPath": os.path.join(util.home_dir(), "guard.err.log"),
    }
    with open(path, "wb") as fh:
        plistlib.dump(payload, fh, fmt=plistlib.FMT_XML)
    uid = os.getuid()
    _launchctl("bootout", "gui/%d/%s" % (uid, LABEL))
    result = _launchctl("bootstrap", "gui/%d" % uid, path)
    if result.returncode != 0:
        fallback = _launchctl("load", "-w", path)
        if fallback.returncode != 0:
            raise AutostartError(fallback.stderr.strip() or result.stderr.strip() or "launchctl 加载失败")
    return {"installed": True, "method": "launchd", "path": path}


def _macos_uninstall() -> Dict[str, Any]:
    path = plist_path()
    uid = os.getuid()
    _launchctl("bootout", "gui/%d/%s" % (uid, LABEL))
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise AutostartError("无法删除 %s：%s" % (path, exc))
    return {"installed": False, "path": path}


def _macos_status() -> Dict[str, Any]:
    path = plist_path()
    result = _launchctl("print", "gui/%d/%s" % (os.getuid(), LABEL))
    return {"installed": os.path.exists(path), "loaded": result.returncode == 0, "path": path}


def _winreg():
    import winreg

    return winreg


def _windows_install() -> Dict[str, Any]:
    winreg = _winreg()
    python = sys.executable
    pythonw = Path(python).with_name("pythonw.exe")
    if pythonw.exists():
        python = str(pythonw)
    command = subprocess.list2cmdline([python, *guard_command()[1:]])
    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, WINDOWS_RUN_KEY, 0, winreg.KEY_SET_VALUE)
    try:
        winreg.SetValueEx(key, WINDOWS_VALUE, 0, winreg.REG_SZ, command)
    finally:
        winreg.CloseKey(key)
    return {"installed": True, "method": "run-key", "command": command}


def _windows_uninstall() -> Dict[str, Any]:
    winreg = _winreg()
    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, WINDOWS_RUN_KEY, 0, winreg.KEY_SET_VALUE)
    try:
        try:
            winreg.DeleteValue(key, WINDOWS_VALUE)
        except FileNotFoundError:
            pass
    finally:
        winreg.CloseKey(key)
    return {"installed": False}


def _windows_status() -> Dict[str, Any]:
    winreg = _winreg()
    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, WINDOWS_RUN_KEY)
    try:
        try:
            value = winreg.QueryValueEx(key, WINDOWS_VALUE)[0]
        except FileNotFoundError:
            value = None
        return {"installed": bool(value), "command": value}
    finally:
        winreg.CloseKey(key)


def install() -> Dict[str, Any]:
    if sys.platform == "darwin":
        return _macos_install()
    if sys.platform == "win32":
        return _windows_install()
    raise AutostartError("当前系统不支持自动启动（仅 macOS / Windows）")


def uninstall() -> Dict[str, Any]:
    if sys.platform == "darwin":
        return _macos_uninstall()
    if sys.platform == "win32":
        return _windows_uninstall()
    raise AutostartError("当前系统不支持自动启动（仅 macOS / Windows）")


def status() -> Dict[str, Any]:
    if sys.platform == "darwin":
        return _macos_status()
    if sys.platform == "win32":
        return _windows_status()
    raise AutostartError("当前系统不支持自动启动（仅 macOS / Windows）")
