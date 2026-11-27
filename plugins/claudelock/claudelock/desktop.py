"""Desktop integration: point the OS HTTP/HTTPS proxy at the guard.

macOS uses ``networksetup`` (needs admin for writes). Windows uses the per-user
WinINET settings in the registry (no admin). The previous settings are saved so
``claudelock uninstall`` can put them back.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from typing import Any, Dict, List, Optional

from . import util
from .config import Config

NETWORKSETUP = "/usr/sbin/networksetup"


class DesktopError(RuntimeError):
    pass


def supported() -> bool:
    return sys.platform in ("darwin", "win32")


def backup_path() -> str:
    return os.path.join(util.home_dir(), "system_proxy_backup.json")


# ---------------------------------------------------------------------------
# macOS
# ---------------------------------------------------------------------------


def _services() -> List[str]:
    try:
        proc = subprocess.run(
            [NETWORKSETUP, "-listallnetworkservices"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
    except OSError as exc:
        raise DesktopError("无法运行 networksetup：%s" % exc)
    if proc.returncode != 0:
        raise DesktopError("networksetup 读取网络服务失败")
    services = []
    for line in proc.stdout.splitlines()[1:]:
        line = line.strip()
        if line and not line.startswith("*"):
            services.append(line)
    return services


def _parse_proxy(text: str) -> Dict[str, Any]:
    enabled = False
    server = ""
    port = 0
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "enabled":
            enabled = value.lower() == "yes"
        elif key == "server":
            server = value
        elif key == "port":
            try:
                port = int(value)
            except ValueError:
                port = 0
    return {"enabled": enabled, "server": server, "port": port}


def _get_macos_proxy(service: str) -> Dict[str, Any]:
    web = _parse_proxy(_net(["-getwebproxy", service], sudo=False))
    secure = _parse_proxy(_net(["-getsecurewebproxy", service], sudo=False))
    bypass_text = _net(["-getproxybypassdomains", service], sudo=False)
    bypass = []
    for line in bypass_text.splitlines():
        line = line.strip()
        if not line or line.lower().startswith("there aren't any"):
            continue
        bypass.append(line)
    return {"web": web, "secure": secure, "bypass": bypass}


def _net(args: List[str], sudo: bool = True) -> str:
    command = [NETWORKSETUP] + args
    if sudo and hasattr(os, "geteuid") and os.geteuid() != 0:
        command = ["sudo"] + command
    try:
        proc = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
    except OSError as exc:
        raise DesktopError("无法运行 networksetup：%s" % exc)
    if proc.returncode != 0:
        raise DesktopError(proc.stderr.strip() or proc.stdout.strip() or "networksetup 执行失败")
    return proc.stdout


def _ensure_sudo() -> None:
    if not hasattr(os, "geteuid") or os.geteuid() == 0:
        return
    probe = subprocess.run(["sudo", "-n", "true"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if probe.returncode == 0:
        return
    if not sys.stdin.isatty():
        raise DesktopError("设置系统代理需要管理员权限，请在终端中运行 claudelock install")
    try:
        subprocess.run(["sudo", "-v"], check=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise DesktopError("无法获取管理员权限：%s" % exc)


def _macos_enable(cfg: Config) -> Dict[str, Any]:
    services = _services()
    if not services:
        raise DesktopError("没有找到可配置的网络服务")
    _ensure_sudo()
    existing = util.read_json(backup_path(), {}) or {}
    backup = existing if isinstance(existing, dict) else {}
    saved = backup.get("services")
    if not isinstance(saved, dict):
        saved = {}
        backup["services"] = saved
    for service in services:
        if service not in saved:
            saved[service] = _get_macos_proxy(service)
    backup["platform"] = "darwin"
    util.write_json(backup_path(), backup)
    applied = []
    for service in services:
        _net(["-setwebproxy", service, cfg.proxy.host, str(cfg.proxy.port)])
        _net(["-setsecurewebproxy", service, cfg.proxy.host, str(cfg.proxy.port)])
        _net(["-setproxybypassdomains", service, "127.0.0.1", "localhost", "*.local", "169.254/16"])
        applied.append(service)
    return {"enabled": True, "services": applied}


def _macos_disable(cfg: Config) -> Dict[str, Any]:
    _ensure_sudo()
    backup = util.read_json(backup_path(), {}) or {}
    saved = backup.get("services") if isinstance(backup, dict) else None
    restored = []
    if isinstance(saved, dict) and saved:
        for service, state in saved.items():
            try:
                web = state.get("web") or {}
                secure = state.get("secure") or {}
                if web.get("enabled") and web.get("server"):
                    _net(["-setwebproxy", service, str(web["server"]), str(web.get("port") or 0)])
                else:
                    _net(["-setwebproxystate", service, "off"])
                if secure.get("enabled") and secure.get("server"):
                    _net(["-setsecurewebproxy", service, str(secure["server"]), str(secure.get("port") or 0)])
                else:
                    _net(["-setsecurewebproxystate", service, "off"])
                bypass = state.get("bypass") or []
                _net(["-setproxybypassdomains", service] + (bypass if bypass else ["Empty"]))
                restored.append(service)
            except DesktopError:
                continue
        try:
            os.unlink(backup_path())
        except OSError:
            pass
        return {"enabled": False, "restored": restored}
    # No backup: only turn off a proxy that points at us.
    for service in _services():
        state = _get_macos_proxy(service)
        web = state["web"]
        if web.get("enabled") and web.get("server") == cfg.proxy.host and web.get("port") == cfg.proxy.port:
            _net(["-setwebproxystate", service, "off"])
            _net(["-setsecurewebproxystate", service, "off"])
            restored.append(service)
    return {"enabled": False, "restored": restored}


# ---------------------------------------------------------------------------
# Windows
# ---------------------------------------------------------------------------


def _winreg():
    import winreg

    return winreg


def _win_snapshot() -> Dict[str, Any]:
    winreg = _winreg()
    key = winreg.OpenKey(
        winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    )
    try:
        values: Dict[str, Any] = {}
        for name in ("ProxyEnable", "ProxyServer", "ProxyOverride"):
            try:
                values[name] = winreg.QueryValueEx(key, name)[0]
            except FileNotFoundError:
                values[name] = None
        return values
    finally:
        winreg.CloseKey(key)


def _win_notify() -> None:
    try:
        import ctypes

        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, 39, 0, 0)  # SETTINGS_CHANGED
        wininet.InternetSetOptionW(0, 37, 0, 0)  # REFRESH
    except Exception:  # noqa: BLE001 - best effort
        pass


def _windows_enable(cfg: Config) -> Dict[str, Any]:
    winreg = _winreg()
    backup = util.read_json(backup_path(), {}) or {}
    if not isinstance(backup, dict) or "values" not in backup:
        backup = {"platform": "win32", "values": _win_snapshot()}
        util.write_json(backup_path(), backup)
    key = winreg.OpenKey(
        winreg.HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        0,
        winreg.KEY_SET_VALUE,
    )
    try:
        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, "%s:%d" % (cfg.proxy.host, cfg.proxy.port))
        winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, "localhost;127.0.0.1;::1;<local>")
    finally:
        winreg.CloseKey(key)
    _win_notify()
    return {"enabled": True}


def _windows_disable(cfg: Config) -> Dict[str, Any]:
    winreg = _winreg()
    backup = util.read_json(backup_path(), {}) or {}
    values = backup.get("values") if isinstance(backup, dict) else None
    key = winreg.OpenKey(
        winreg.HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        0,
        winreg.KEY_SET_VALUE,
    )
    try:
        if isinstance(values, dict):
            for name, value in values.items():
                if value is None:
                    try:
                        winreg.DeleteValue(key, name)
                    except FileNotFoundError:
                        pass
                else:
                    kind = winreg.REG_DWORD if name == "ProxyEnable" else winreg.REG_SZ
                    winreg.SetValueEx(key, name, 0, kind, value)
        else:
            current = _win_snapshot()
            if str(current.get("ProxyServer") or "").startswith("%s:%d" % (cfg.proxy.host, cfg.proxy.port)):
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
    finally:
        winreg.CloseKey(key)
    try:
        os.unlink(backup_path())
    except OSError:
        pass
    _win_notify()
    return {"enabled": False}


# ---------------------------------------------------------------------------
# public API
# ---------------------------------------------------------------------------


def enable(cfg: Config) -> Dict[str, Any]:
    if sys.platform == "darwin":
        return _macos_enable(cfg)
    if sys.platform == "win32":
        return _windows_enable(cfg)
    raise DesktopError("当前系统不支持自动设置系统代理（仅 macOS / Windows）")


def disable(cfg: Config) -> Dict[str, Any]:
    if sys.platform == "darwin":
        return _macos_disable(cfg)
    if sys.platform == "win32":
        return _windows_disable(cfg)
    raise DesktopError("当前系统不支持自动设置系统代理（仅 macOS / Windows）")


def status(cfg: Config) -> Dict[str, Any]:
    if sys.platform == "darwin":
        services = {}
        pointing = []
        for service in _services():
            state = _get_macos_proxy(service)
            services[service] = state
            web = state["web"]
            if web.get("enabled") and web.get("server") == cfg.proxy.host and web.get("port") == cfg.proxy.port:
                pointing.append(service)
        return {"platform": "darwin", "services": services, "pointing_to_guard": pointing}
    if sys.platform == "win32":
        values = _win_snapshot()
        server = str(values.get("ProxyServer") or "")
        expected = "%s:%d" % (cfg.proxy.host, cfg.proxy.port)
        return {
            "platform": "win32",
            "values": values,
            "pointing_to_guard": bool(values.get("ProxyEnable")) and server.startswith(expected),
        }
    raise DesktopError("当前系统不支持自动设置系统代理（仅 macOS / Windows）")
