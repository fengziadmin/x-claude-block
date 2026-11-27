"""Command line interface: ``claudelock <command>``."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from . import __version__, integrations, netstate, policy, util
from .config import Config, ConfigError
from .probes import run_probes
from .server import GuardServer, guard_lock, log_path, pid_path, read_pid, setup_logging
from .state import load_status_file

STATE_LABEL = {
    "ok": ("OK", "已锁定：出口身份持续校验通过"),
    "blocked": ("BLOCK", "阻断中：外发请求会被拒绝"),
    "verifying": ("VERIFY", "校验中：完成验证前一律阻断"),
    "stale": ("STALE", "校验过期：重新校验期间阻断"),
    "paused": ("PAUSED", "已暂停：外发请求仍然全部阻断"),
    "disarmed": ("DISARMED", "未上锁：外发请求全部阻断"),
}


class ApiError(RuntimeError):
    pass


class GuardNotListening(ApiError):
    pass


class Color:
    def __init__(self, enabled: Optional[bool] = None):
        self.enabled = sys.stdout.isatty() if enabled is None else enabled

    def _wrap(self, code: str, text: str) -> str:
        return "\033[%sm%s\033[0m" % (code, text) if self.enabled else text

    def green(self, text: str) -> str:
        return self._wrap("32", text)

    def red(self, text: str) -> str:
        return self._wrap("31", text)

    def yellow(self, text: str) -> str:
        return self._wrap("33", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def bold(self, text: str) -> str:
        return self._wrap("1", text)


C = Color()


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _config_path(args: argparse.Namespace) -> str:
    return os.path.abspath(args.config or os.environ.get("CLAUDELOCK_CONFIG") or util.config_path())


def _load_cfg(args: argparse.Namespace, create: bool = True) -> Config:
    return Config.load(_config_path(args), create=create)


def _token(args: argparse.Namespace, required: bool = True) -> Optional[str]:
    token = getattr(args, "token", None)
    if token:
        return token
    try:
        with open(os.path.join(util.home_dir(), "control.token"), "r", encoding="utf-8") as fh:
            token = fh.read().strip()
    except OSError:
        token = None
    if required and not token:
        raise ApiError("缺少控制令牌：%s 不存在（guard 启动时会生成）" % os.path.join(util.home_dir(), "control.token"))
    return token or None


def _api(
    control_url: str,
    method: str,
    path: str,
    token: Optional[str] = None,
    body: Optional[Dict[str, Any]] = None,
    timeout: float = 15.0,
) -> Tuple[int, Dict[str, Any]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(control_url + path, data=data, method=method)
    request.add_header("Accept", "application/json")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    if token:
        request.add_unredirected_header("X-ClaudeLock-Token", token)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8", "replace") or "{}")
            if not isinstance(payload, dict):
                raise ValueError("expected a JSON object")
            return response.status, payload
    except urllib.error.HTTPError as exc:
        try:
            payload = json.loads(exc.read().decode("utf-8", "replace") or "{}")
        except (ValueError, OSError):
            payload = {"error": "HTTP %s" % exc.code}
        return exc.code, payload
    except ValueError as exc:
        raise ApiError("控制接口响应格式错误（%s）：%s" % (control_url, exc)) from exc
    except (urllib.error.URLError, OSError) as exc:
        if isinstance(getattr(exc, "reason", exc), ConnectionRefusedError):
            raise GuardNotListening("控制端口未监听（%s）" % control_url) from exc
        raise ApiError("无法连接 guard（%s）：%s" % (control_url, exc)) from exc


def _print_verdict(verdict: Dict[str, Any], verbose: bool = True) -> None:
    ok = bool(verdict.get("ok"))
    tag = C.green("PASS") if ok else C.red("BLOCK")
    print("%s  %s" % (tag, verdict.get("reason") or ""))
    egress = verdict.get("egress") or {}
    if egress.get("ip"):
        print("      出口: %s  %s  %s  %s" % (
            egress.get("ip"),
            egress.get("country") or "?",
            egress.get("asn") or "ASN?",
            egress.get("org") or "",
        ))
    if verbose:
        for check in verdict.get("checks") or []:
            if not check.get("required"):
                mark = C.dim("–")
            else:
                mark = C.green("✓") if check.get("ok") else C.red("✗")
            print("      %s %-24s %s" % (mark, check.get("name"), check.get("detail")))
        net = verdict.get("net") or {}
        if net:
            print(
                "      本机: %s via %s (%s)  ssid=%s  dns=%s"
                % (
                    net.get("local_ip") or "?",
                    net.get("gateway") or "?",
                    net.get("interface") or "?",
                    net.get("ssid") or "?",
                    ",".join(net.get("dns_servers") or []) or "?",
                )
            )


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------


def cmd_run(args: argparse.Namespace) -> int:
    cfg = _load_cfg(args, create=True)
    setup_logging(cfg.log_level)
    try:
        with guard_lock():
            token = args.token or os.environ.pop("CLAUDELOCK_START_TOKEN", None)
            server = GuardServer(cfg, _config_path(args), token=token, persist=True)
            return server.run_forever()
    except RuntimeError as exc:
        print(C.red("启动失败：%s" % exc), file=sys.stderr)
        return 1


def _record_url(record: dict) -> Optional[str]:
    url = record.get("control")
    if url is None:
        return None
    match = re.fullmatch(r"http://(?:127\.0\.0\.1|localhost):([0-9]{1,5})", str(url))
    if not match or not 1 <= int(match[1]) <= 65535:
        raise ApiError("pid 文件中的控制地址无效")
    return url


def _running_guard(record: dict, fallback_url: str) -> Optional[dict]:
    if not isinstance(record, dict) or not record.get("pid"):
        return None
    try:
        code, snap = _api(_record_url(record) or fallback_url, "GET", "/status", timeout=1)
    except ApiError:
        return None
    if code != 200 or snap.get("product") != "claudelock" or snap.get("pid") != record["pid"]:
        return None
    if record.get("instance_id") and record["instance_id"] != snap.get("instance_id"):
        return None
    return snap


def _background_options() -> dict:
    if sys.platform == "win32":
        return {"creationflags": subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def _await_first_verdict(control_url: str, timeout: float = 12.0) -> Optional[dict]:
    """Wait for the first probe result so ``start`` and ``launch`` can run back-to-back."""
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            code, snap = _api(control_url, "GET", "/status", timeout=2.0)
        except ApiError:
            return last
        if code == 200:
            last = snap
            if snap.get("state") != "verifying":
                return snap
        time.sleep(0.25)
    return last


def cmd_start(args: argparse.Namespace) -> int:
    cfg = _load_cfg(args, create=True)
    record = read_pid() or {}
    running = _running_guard(record, cfg.control_url)
    if running:
        print("ClaudeLock 已在运行（pid %d）" % running["pid"])
        print("  控制台: %s" % (record.get("control") or cfg.control_url))
        return 0
    util.ensure_home()
    pkg_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = dict(os.environ)
    env["CLAUDELOCK_HOME"] = os.path.abspath(util.home_dir())
    env["PYTHONIOENCODING"] = "utf-8"
    if args.token:
        env["CLAUDELOCK_START_TOKEN"] = args.token
    env["PYTHONPATH"] = pkg_parent + ((os.pathsep + env["PYTHONPATH"]) if env.get("PYTHONPATH") else "")
    logfile_path = log_path()
    logfile = open(logfile_path, "ab")
    try:
        process = subprocess.Popen(
            [sys.executable, "-m", "claudelock", "run", "--config", _config_path(args)],
            stdout=logfile,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            cwd=pkg_parent,
            env=env,
            **_background_options(),
        )
    finally:
        logfile.close()
    deadline = time.monotonic() + 10
    snap = None
    while time.monotonic() < deadline and process.poll() is None:
        record = read_pid() or {}
        if isinstance(record, dict) and record.get("pid") == process.pid:
            snap = _running_guard(record, cfg.control_url)
            if snap:
                break
        time.sleep(0.1)
    if process.poll() is not None:
        print(C.red("启动失败，日志尾部（%s）：" % logfile_path), file=sys.stderr)
        try:
            with open(logfile_path, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh.readlines()[-15:]:
                    sys.stderr.write("  " + line)
        except OSError:
            pass
        return 1
    if snap is None:
        print(C.red("guard 未在 10 秒内就绪，请检查 %s" % logfile_path), file=sys.stderr)
        # This handle belongs to the child we just created, never a persisted PID.
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        return 1
    if cfg.arm_on_start and snap.get("state") == "verifying":
        snap = _await_first_verdict(
            record.get("control") or cfg.control_url,
            timeout=max(12.0, cfg.probes.timeout_seconds + 6.0),
        ) or snap

    print(C.green("ClaudeLock 已启动") + "（pid %d）" % process.pid)
    print("  代理:      %s" % record["proxy"])
    print("  控制台:    %s" % record["control"])
    print("  配置文件:  %s" % _config_path(args))
    print("  控制令牌:  %s" % os.path.join(util.home_dir(), "control.token"))
    print("  日志:      %s" % logfile_path)
    print("  停止:      在同一路径把 start 换成 stop")
    verdict = snap.get("verdict") or {}
    state = snap.get("state")
    if state == "ok":
        print(C.green("  当前网络已通过锁定校验：%s" % (verdict.get("reason") or "")))
        print("  下一步：Claude Code 在项目目录运行 launch；Claude Desktop 把系统代理设为 %s。" % cfg.proxy_url)
    elif state == "blocked":
        print(C.yellow("  已启动，但当前网络不满足锁定策略：%s" % (verdict.get("reason") or "")))
        print("  launch 会拒绝启动 Claude。修正网络或 ~/.claudelock/config.json 后重启 guard。")
    elif state == "verifying":
        print(C.yellow("  已启动，首次出口校验尚未完成。等 3–6 秒后运行 status 确认 OK，再 launch。"))
    else:
        print(C.yellow("  注意：当前状态 %s —— %s" % (state, verdict.get("reason") or "尚未通过校验")))
    return 0


def cmd_stop(args: argparse.Namespace) -> int:
    record = read_pid() or {}
    if not isinstance(record, dict):
        raise ApiError("pid 文件格式错误")
    config_path = _config_path(args)
    explicit_config = args.config or os.environ.get("CLAUDELOCK_CONFIG")
    use_record = not explicit_config or os.path.normcase(str(record.get("config", ""))) == os.path.normcase(config_path)
    control_url = _record_url(record) if use_record else None
    if not control_url and not explicit_config and not os.path.exists(config_path):
        if not record:
            print("ClaudeLock 未在运行")
            return 0
        control_url = Config().control_url
    elif not control_url:
        control_url = _load_cfg(args, create=False).control_url

    try:
        # Check reachability before reading credentials so repeated stops are harmless.
        status, snapshot = _api(control_url, "GET", "/status", timeout=2)
        if status != 200 or snapshot.get("product") != "claudelock" or not snapshot.get("pid"):
            raise ApiError("无法确认 ClaudeLock 控制接口（%s，HTTP %d）" % (control_url, status))
    except GuardNotListening:
        if record and use_record:
            if not record.get("instance_id"):
                raise ApiError("控制端口未监听，无法确认旧启动记录对应的 guard；下次启动会更新记录")
            # Only modern guards hold this lock for their whole lifetime.
            try:
                with guard_lock():
                    if read_pid() == record:
                        os.unlink(pid_path())
            except RuntimeError as exc:
                raise ApiError("guard 仍持有运行锁，无法确认已停止") from exc
        print("ClaudeLock 未在运行")
        return 0

    if use_record and record.get("pid") is not None and record["pid"] != snapshot["pid"]:
        raise ApiError("控制接口报告的 PID 与启动记录不符，已取消停止请求")
    instance = snapshot.get("instance_id")
    if use_record and record and record.get("instance_id") != instance:
        raise ApiError("启动记录对应的 guard 实例已经改变，已取消停止请求")
    body = {"instance_id": instance} if instance else {}
    status, reply = _api(control_url, "POST", "/shutdown", token=_token(args), body=body, timeout=3)
    if status != 200 or reply.get("shutdown") is not True:
        raise ApiError("guard 拒绝停止请求（HTTP %d），请检查控制令牌和控制地址" % status)

    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if use_record and record and not os.path.exists(pid_path()):
            break  # The guard removes its own record after both listeners close.
        try:
            status, current = _api(control_url, "GET", "/status", timeout=1)
        except GuardNotListening:
            break
        except ApiError:
            # A reset or timeout may be transient while the listener drains.
            pass
        else:
            if status == 200 and (current.get("pid") != snapshot["pid"] or current.get("instance_id") != instance):
                break
        time.sleep(0.1)
    else:
        raise ApiError("guard 已接受停止请求，但在 8 秒内未确认关闭")
    print(C.green("ClaudeLock 已停止"))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    cfg = _load_cfg(args, create=True)
    stale = False
    try:
        _, snap = _api(cfg.control_url, "GET", "/status", timeout=3.0)
    except ApiError as exc:
        snap = load_status_file()
        if not snap:
            print(C.red(str(exc)), file=sys.stderr)
            print("guard 尚未启动？运行：claudelock start", file=sys.stderr)
            return 1
        stale = True
    if args.json:
        print(json.dumps(snap, ensure_ascii=False, indent=2))
        return 0
    if stale:
        print(C.yellow("guard 未运行，以下是最后一次落盘状态（可能已过期）"))
    state = snap.get("state") or "verifying"
    tag, human = STATE_LABEL.get(state, (state.upper(), ""))
    color = C.green if state == "ok" else (C.red if state in ("blocked", "disarmed") else C.yellow)
    print("%s v%s  pid=%s  uptime=%s" % (
        C.bold("ClaudeLock"), snap.get("version"), snap.get("pid"), util.human_duration(snap.get("uptime_seconds"))
    ))
    print("状态: %s  %s" % (color(tag), human))
    verdict = snap.get("verdict") or {}
    if verdict:
        print("判定: %s  %s" % (C.green("PASS") if verdict.get("ok") else C.red("BLOCK"), verdict.get("reason") or ""))
        egress = verdict.get("egress") or {}
        if egress.get("ip"):
            print("出口: %s  %s  %s  %s" % (
                egress.get("ip"), egress.get("country") or "?",
                egress.get("asn") or "ASN?", egress.get("org") or "",
            ))
        age = verdict.get("age_seconds")
        print("校验: %s（%s 前，有效期 %ss）" % (
            C.green("fresh") if verdict.get("fresh") else C.yellow("stale/expired"),
            age if age is not None else "?",
            (snap.get("config") or {}).get("ttl_seconds"),
        ))
        for check in verdict.get("checks") or []:
            if check.get("required") and not check.get("ok"):
                print("      %s %s: %s" % (C.red("✗"), check.get("name"), check.get("detail")))
        net = verdict.get("net") or {}
        if net:
            print("本机: %s via %s (%s)  ssid=%s  dns=%s" % (
                net.get("local_ip") or "?", net.get("gateway") or "?", net.get("interface") or "?",
                net.get("ssid") or "?", ",".join(net.get("dns_servers") or []) or "?",
            ))
    counters = snap.get("counters") or {}
    print("放行=%s 阻断=%s 断连=%s 活跃连接=%d" % (
        counters.get("allowed", 0), counters.get("blocked", 0),
        counters.get("tunnels_closed", 0), len(snap.get("tunnels") or []),
    ))
    conf = snap.get("config") or {}
    print("代理=%s  控制台=%s" % (conf.get("proxy"), conf.get("control")))
    events = snap.get("events") or []
    if events:
        print("最近事件:")
        for event in events[-4:]:
            print("  %s %-14s %s" % (util.short_ts(event.get("ts")), event.get("kind"), event.get("message")))
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    cfg = _load_cfg(args, create=True)
    try:
        code, payload = _api(cfg.control_url, "POST", "/check", timeout=20.0)
    except ApiError as exc:
        print(C.red(str(exc)), file=sys.stderr)
        return 3
    verdict = payload.get("verdict") or {}
    if args.json:
        print(json.dumps(verdict, ensure_ascii=False, indent=2))
    else:
        _print_verdict(verdict)
    return 0 if verdict.get("ok") else 2


def cmd_lock(args: argparse.Namespace) -> int:
    cfg = _load_cfg(args, create=True)
    try:
        code, payload = _api(cfg.control_url, "POST", "/lock", token=_token(args), timeout=20.0)
    except ApiError as exc:
        print(C.red(str(exc)), file=sys.stderr)
        return 3
    if code != 200:
        print(C.red("上锁失败：%s" % (payload.get("error") or code)), file=sys.stderr)
        return 1
    if payload.get("ok"):
        print(C.green("已上锁") + "  " + str(payload.get("reason") or ""))
        return 0
    print(C.yellow("已上锁，但当前网络不满足锁定条件 —— 外发会被阻断"))
    print("  " + str(payload.get("reason") or ""))
    print("  调整网络后运行 claudelock check；或修改配置中的 expected。")
    return 2


def cmd_pause(args: argparse.Namespace) -> int:
    cfg = _load_cfg(args, create=True)
    minutes = args.minutes
    try:
        code, payload = _api(
            cfg.control_url, "POST", "/pause?minutes=%s" % minutes, token=_token(args), timeout=10.0
        )
    except ApiError as exc:
        print(C.red(str(exc)), file=sys.stderr)
        return 3
    if code != 200:
        print(C.red("暂停失败：%s" % (payload.get("error") or code)), file=sys.stderr)
        return 1
    print(C.yellow("guard 已暂停至 %s（暂停期间所有外发仍被阻断，仅停止主动探测）" % util.iso(payload.get("paused_until"))))
    return 0


def cmd_resume(args: argparse.Namespace) -> int:
    cfg = _load_cfg(args, create=True)
    try:
        code, payload = _api(cfg.control_url, "POST", "/resume", token=_token(args), timeout=20.0)
    except ApiError as exc:
        print(C.red(str(exc)), file=sys.stderr)
        return 3
    if code != 200:
        print(C.red("恢复失败：%s" % (payload.get("error") or code)), file=sys.stderr)
        return 1
    verdict = payload.get("verdict") or {}
    _print_verdict(verdict)
    return 0 if payload.get("ok") else 2


def cmd_launch(args: argparse.Namespace) -> int:
    cfg = _load_cfg(args, create=False)
    code, health = _api(cfg.control_url, "GET", "/health", timeout=3)
    if code != 200 or health.get("ok") is not True:
        print("ClaudeLock 拒绝启动 Claude：%s" % (health.get("reason") or "guard 未就绪"), file=sys.stderr)
        return 2
    env = dict(os.environ)
    for key in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY"):
        value = "localhost,127.0.0.1,::1" if key == "NO_PROXY" else cfg.proxy_url
        env[key] = value
        if sys.platform != "win32":
            env[key.lower()] = value
    env["CLAUDELOCK_CONFIG"] = _config_path(args)
    env["CLAUDELOCK_HOME"] = os.path.abspath(util.home_dir())
    arguments = args.claude_args
    if arguments[:1] == ["--"]:
        arguments = arguments[1:]
    if sys.platform == "win32":
        executable = shutil.which("claude.exe")
        if not executable:
            raise ApiError("找不到 claude.exe，请安装原生 Claude Code 并将其加入 PATH")
        return subprocess.call([executable, *arguments], env=env)
    os.execvpe("claude", ["claude", *arguments], env)


def cmd_env(args: argparse.Namespace) -> int:
    try:
        cfg = _load_cfg(args, create=False)
    except ConfigError:
        cfg = Config()
    prefix = "$env:" if sys.platform == "win32" else "export "
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY"):
        value = "localhost,127.0.0.1,::1" if name == "NO_PROXY" else cfg.proxy_url
        print('%s%s="%s"' % (prefix, name, value))
    return 0


def cmd_learn(args: argparse.Namespace) -> int:
    cfg = _load_cfg(args, create=True)
    try:
        _, snap = _api(cfg.control_url, "GET", "/status", timeout=3.0)
    except ApiError:
        print(C.red("需要先启动 guard：claudelock start"), file=sys.stderr)
        return 3
    verdict = snap.get("verdict") or {}
    if not verdict.get("ok"):
        print(C.red("当前网络未通过校验，拒绝学习。"))
        _print_verdict(verdict)
        return 2
    egress = verdict.get("egress") or {}
    net = verdict.get("net") or {}
    baseline = {
        "locked_at": time.time(),
        "locked_at_iso": util.iso(time.time()),
        "ip": egress.get("ip"),
        "country": egress.get("country"),
        "asn": egress.get("asn"),
        "org": egress.get("org"),
        "ssid": net.get("ssid"),
        "interface": net.get("interface"),
        "gateway": net.get("gateway"),
        "dns_servers": net.get("dns_servers") or [],
    }
    util.write_json(os.path.join(util.home_dir(), "baseline.json"), baseline)
    print(C.green("已记录当前网络基线") + "  %s / %s / %s" % (baseline["ip"], baseline["country"], baseline["asn"] or "ASN?"))
    print("  写入: %s" % os.path.join(util.home_dir(), "baseline.json"))

    if args.write_config:
        country = baseline.get("country")
        asn = baseline.get("asn")
        if not country or not asn:
            print(C.red("出口国家或 ASN 缺失，无法写入配置（探测源不完整）"), file=sys.stderr)
            return 2
        cfg.expected.countries = [country]
        cfg.expected.asns = [asn]
        if args.with_ssid:
            if not baseline.get("ssid"):
                print(C.red("无法读取 SSID，拒绝写入 SSID 锁定"), file=sys.stderr)
                return 2
            cfg.expected.wifi_ssids = [baseline["ssid"]]
        if args.with_prefix:
            try:
                prefix = str(ipaddress.ip_network(str(baseline["ip"]) + "/24", strict=False))
            except ValueError:
                print(C.red("无法从出口 IP 推导 /24 前缀"), file=sys.stderr)
                return 2
            cfg.expected.ip_prefixes = [prefix]
        cfg.save(_config_path(args))
        print("  已更新配置: countries=%s asns=%s ssid=%s prefixes=%s" % (
            cfg.expected.countries, cfg.expected.asns,
            cfg.expected.wifi_ssids, cfg.expected.ip_prefixes,
        ))
        try:
            code, payload = _api(cfg.control_url, "POST", "/reload", token=_token(args), timeout=10.0)
            if code == 200:
                print(C.green("  配置已热加载"))
                for warning in payload.get("warnings") or []:
                    print(C.yellow("  注意: " + warning))
            else:
                print(C.yellow("  热加载失败（%s），请重启 guard" % (payload.get("error") or code)))
        except ApiError as exc:
            print(C.yellow("  热加载失败：%s（请重启 guard）" % exc))
    return 0


def _port_free(host: str, port: int) -> bool:
    if port == 0:
        return True
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_EXCLUSIVEADDRUSE", socket.SO_REUSEADDR), 1)
        sock.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def cmd_doctor(args: argparse.Namespace) -> int:
    title = "ClaudeLock 诊断"
    print(C.bold(title))
    print("=" * 60)
    cfg = _load_cfg(args, create=True)
    print("配置: %s" % _config_path(args))
    print("  expected: countries=%s blocked=%s asns=%s org=%s ssid=%s dns=%s" % (
        cfg.expected.countries, cfg.expected.blocked_countries, cfg.expected.asns,
        cfg.expected.org_contains, cfg.expected.wifi_ssids, cfg.expected.dns_servers,
    ))
    print("  probes:   quorum=%d ttl=%ss interval=%ss timeout=%ss" % (
        cfg.probes.quorum, cfg.probes.ttl_seconds, cfg.probes.interval_seconds, cfg.probes.timeout_seconds,
    ))
    print("  proxy:    %s   control: %s" % (cfg.proxy_url, cfg.control_url))
    print()

    print(C.bold("[1] 本机网络"))
    try:
        net = netstate.collect()
        print("  " + netstate.describe(net))
        print("  is_wifi=%s  ipv6_default=%s" % (net.is_wifi, ",".join(net.ipv6_default_interfaces) or "-"))
        if net.ssid_error:
            print(C.yellow("  注意: SSID 不可读（%s）" % net.ssid_error))
    except Exception as exc:  # noqa: BLE001
        net = None
        print(C.red("  读取失败: %s" % exc))
    print()

    print(C.bold("[2] 出口探测（每个请求直连，不走系统代理）"))
    started = time.time()
    report = run_probes(cfg)
    print("  用时 %.0fms" % ((time.time() - started) * 1000))
    for result in report.results:
        if result.ok:
            print("  %s %-12s %-15s %-3s %-8s %5sms" % (
                C.green("✓"), result.name, result.ip, result.country or "?", result.asn or "-", result.latency_ms,
            ))
        else:
            print("  %s %-12s %s" % (C.red("✗"), result.name, result.error))
    print("  quorum=%s ip_agreement=%s country_agreement=%s" % (
        report.quorum_met, report.ip_agreement, report.country_agreement,
    ))
    print()

    print(C.bold("[3] 策略判定"))
    verdict = policy.evaluate(cfg, report, net) if net is not None else policy.blocked("无法读取本机网络", cfg)
    _print_verdict(verdict.to_dict(), verbose=False)
    for check in verdict.checks:
        if not check.required:
            mark = C.dim("–")
        else:
            mark = C.green("✓") if check.ok else C.red("✗")
        print("  %s %-24s %s" % (mark, check.name, check.detail))
    print()

    print(C.bold("[4] 端口 / 进程"))
    for label, host, port in (("proxy", cfg.proxy.host, cfg.proxy.port), ("control", cfg.control.host, cfg.control.port)):
        free = _port_free(host, port)
        print("  %-8s %s:%s  %s" % (label, host, port, C.green("可用") if free else C.yellow("已被占用")))
    running = _running_guard(read_pid() or {}, cfg.control_url)
    pid = running["pid"] if running else None
    print("  daemon:  %s" % (C.green("运行中 pid=%d" % pid) if pid else C.dim("未运行")))
    try:
        _, health = _api(cfg.control_url, "GET", "/health", timeout=2.0)
        print("  health:  %s (%s)" % ("ok" if health.get("ok") else "not ok", health.get("reason")))
    except ApiError:
        pass
    print()

    print(C.bold("[5] Claude Code 集成"))
    print("  原生插件：运行 claude plugin details claudelock@claudelock-tools 查看组件")
    try:
        status = integrations.check_installed()
        print("  settings: %s" % status.get("settings_path"))
        print("  HTTPS_PROXY: %s" % (status.get("env_proxy") or C.yellow("未设置")))
        print("  settings.json 中的旧版 hook: %s" % ("已安装" if status.get("hook_installed") else C.yellow("未安装")))
    except Exception as exc:  # noqa: BLE001
        print("  检查失败: %s" % exc)
    print()

    if verdict.ok:
        print(C.green("诊断结论：当前网络符合锁定配置，guard 可以放行。"))
        return 0
    print(C.red("诊断结论：当前网络不满足锁定配置（fail-closed，guard 会阻断）。"))
    print("  如果确认这就是你要锁定的网络，运行: claudelock learn --write-config")
    return 2


def cmd_install(args: argparse.Namespace) -> int:
    if not args.apply and not os.path.exists(_config_path(args)):
        cfg = Config()
    else:
        cfg = _load_cfg(args, create=args.apply)
    try:
        result = integrations.install(
            cfg,
            apply=args.apply,
            claude_dir=args.claude_dir,
            bin_dir=args.bin_dir,
            force=args.force,
        )
    except integrations.IntegrationError as exc:
        print(C.red(str(exc)), file=sys.stderr)
        return 1
    print(integrations.describe_plan(result))
    if result.get("applied"):
        print(C.green("\n已写入。备份: %s" % result.get("backup")))
        print("请重启 Claude Code，并使用 %s 启动（或确认 settings.json 的 env 已生效）。" % result["wrapper"])
        print("PATH 提示: 确保 %s 在 PATH 中。" % os.path.dirname(result["wrapper"]))
    else:
        print("\n这是预演（未写入）。加 --apply 执行。")
    return 0


def cmd_uninstall(args: argparse.Namespace) -> int:
    try:
        cfg = _load_cfg(args, create=False)
    except ConfigError:
        cfg = None
    try:
        result = integrations.uninstall(
            apply=args.apply,
            claude_dir=args.claude_dir,
            bin_dir=args.bin_dir,
            purge=args.purge,
            cfg=cfg,
        )
    except integrations.IntegrationError as exc:
        print(C.red(str(exc)), file=sys.stderr)
        return 1
    print("将移除 Claude Code 集成：")
    print("  env: %s" % (", ".join(result["removed_env"]) or "无"))
    print("  hook: %d 条" % result["removed_hooks"])
    if args.purge:
        print("  purge: 删除 claude-locked 与 hook 启动器")
    if result.get("applied"):
        print(C.green("已移除。备份: %s" % result.get("backup")))
    else:
        print("这是预演（未写入）。加 --apply 执行。")
    return 0


def cmd_simulate(args: argparse.Namespace) -> int:
    from .simulate import run_demo

    return run_demo()


def cmd_version(args: argparse.Namespace) -> int:
    print("claudelock %s" % __version__)
    return 0


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", help="配置文件路径（默认 ~/.claudelock/config.json）")
    common.add_argument("--token", help="控制令牌（默认读取 ~/.claudelock/control.token）")

    parser = argparse.ArgumentParser(
        prog="claudelock",
        description="给 Claude 上把锁：外发前校验出口网络身份，不符合就阻断。",
    )
    parser.add_argument("--version", action="version", version="claudelock " + __version__)
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("start", parents=[common], help="后台启动 guard")
    p.set_defaults(func=cmd_start)

    p = sub.add_parser("run", parents=[common], help="前台运行 guard（调试用）")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("stop", parents=[common], help="停止 guard")
    p.set_defaults(func=cmd_stop)

    p = sub.add_parser("status", parents=[common], help="查看状态 / 当前判定")
    p.add_argument("--json", action="store_true", help="输出完整 JSON")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("check", parents=[common], help="立即校验一次（退出码 0/2）")
    p.add_argument("--json", action="store_true", help="输出完整 JSON")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("lock", parents=[common], help="上锁并立即校验")
    p.set_defaults(func=cmd_lock)

    p = sub.add_parser("pause", parents=[common], help="暂停主动探测（暂停期间仍全部阻断）")
    p.add_argument("--minutes", type=float, default=5.0, help="暂停分钟数（默认 5）")
    p.set_defaults(func=cmd_pause)

    p = sub.add_parser("resume", parents=[common], help="恢复锁定")
    p.set_defaults(func=cmd_resume)

    p = sub.add_parser("learn", parents=[common], help="记录当前网络为基线，可写入配置")
    p.add_argument("--write-config", action="store_true", help="把国家/ASN 写入 expected")
    p.add_argument("--with-ssid", action="store_true", help="同时锁定当前 Wi-Fi SSID")
    p.add_argument("--with-prefix", action="store_true", help="同时锁定当前出口 IP /24")
    p.set_defaults(func=cmd_learn)

    p = sub.add_parser("doctor", parents=[common], help="联网诊断：网络、探测、策略、集成")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("launch", parents=[common], help="验证 guard 并通过代理启动 Claude Code")
    p.add_argument("claude_args", nargs=argparse.REMAINDER, help="用 -- 分隔传给 Claude 的参数")
    p.set_defaults(func=cmd_launch)

    p = sub.add_parser("env", parents=[common], help="打印代理环境变量")
    p.set_defaults(func=cmd_env)

    p = sub.add_parser("install", parents=[common], help="安装 Claude Code 集成（默认预演）")
    p.add_argument("--apply", action="store_true", help="实际写入")
    p.add_argument("--force", action="store_true", help="覆盖冲突的 env 值")
    p.add_argument("--claude-dir", help="Claude 配置目录（默认 ~/.claude）")
    p.add_argument("--bin-dir", help="claude-locked 安装目录（默认 ~/.local/bin）")
    p.set_defaults(func=cmd_install)

    p = sub.add_parser("uninstall", parents=[common], help="移除 Claude Code 集成")
    p.add_argument("--apply", action="store_true", help="实际写入")
    p.add_argument("--purge", action="store_true", help="同时删除 claude-locked 和 hook 启动器")
    p.add_argument("--claude-dir", help="Claude 配置目录（默认 ~/.claude）")
    p.add_argument("--bin-dir", help="claude-locked 安装目录")
    p.set_defaults(func=cmd_uninstall)

    p = sub.add_parser("simulate", parents=[common], help="离线演练 Canada 专线故障切换到中国 IP")
    p.set_defaults(func=cmd_simulate)

    p = sub.add_parser("version", parents=[common], help="打印版本")
    p.set_defaults(func=cmd_version)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 1
    try:
        return int(args.func(args))
    except ConfigError as exc:
        print(C.red("配置错误：%s" % exc), file=sys.stderr)
        print("配置文件：%s" % _config_path(args), file=sys.stderr)
        return 1
    except ApiError as exc:
        print(C.red(str(exc)), file=sys.stderr)
        return 3
    except OSError as exc:
        print(C.red("文件操作失败：%s" % exc), file=sys.stderr)
        print("提示：可以用 CLAUDELOCK_HOME 指定一个可写目录，例如 export CLAUDELOCK_HOME=$PWD/.claudelock", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n中断", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
