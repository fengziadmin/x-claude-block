"""Wiring: probe loop + proxy + control server as one process."""

from __future__ import annotations

from contextlib import contextmanager
import logging
import os
import signal
import sys
import threading
import time
from typing import Optional

from . import util
from .config import Config
from .control import ControlApp, ControlServer
from .proxy import ProxyServer
from .state import GuardState

log = logging.getLogger("claudelock")


def pid_path() -> str:
    return os.path.join(util.home_dir(), "claude-lock.pid")


def log_path() -> str:
    return os.path.join(util.home_dir(), "guard.log")


def read_pid() -> Optional[dict]:
    return util.read_json(pid_path(), None)


@contextmanager
def guard_lock():
    """One daemon per state directory, including when its ports are ephemeral."""
    path = os.path.join(util.ensure_home(), "guard.lock")
    with open(path, "a+b") as handle:
        try:
            if sys.platform == "win32":
                import msvcrt
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError("无法独占 guard 状态目录：%s" % exc) from exc
        yield  # Closing the handle releases the lock, including on process exit.


class GuardServer:
    def __init__(
        self,
        cfg: Config,
        config_path: Optional[str] = None,
        token: Optional[str] = None,
        persist: bool = True,
    ):
        self.cfg = cfg
        self.config_path = config_path or util.config_path()
        self.state = GuardState(cfg, persist=persist)
        self.proxy = ProxyServer(cfg, self.state)
        self.control_app = ControlApp(self.state, self.config_path, token=token)
        self.control_app.on_shutdown = self.request_stop
        self.control = ControlServer(self.control_app, cfg.control.host, cfg.control.port)
        self._stop = threading.Event()
        self._started = False

    # ------------------------------------------------------------- lifecycle
    def start(self) -> "GuardServer":
        util.ensure_home()
        try:
            self.proxy.start()
        except OSError as exc:
            raise RuntimeError("无法监听代理端口 %s:%d: %s" % (self.cfg.proxy.host, self.cfg.proxy.port, exc))
        try:
            self.control.start()
        except OSError as exc:
            self.proxy.stop()
            raise RuntimeError(
                "无法监听控制端口 %s:%d: %s" % (self.cfg.control.host, self.cfg.control.port, exc)
            )
        self.state.start()
        util.write_json(
            pid_path(),
            {
                "pid": os.getpid(),
                "started_at": time.time(),
                "instance_id": self.state.instance_id,
                "config": self.config_path,
                "proxy": "http://%s:%d" % (self.cfg.proxy.host, self.proxy.port),
                "control": "http://%s:%d" % (self.cfg.control.host, self.control.port),
            },
        )
        self._started = True
        return self

    def stop(self) -> None:
        if not self._started:
            return
        self.state.log_event("stop", "guard 正在停止")
        self.state.stop()
        self.proxy.stop()
        self.control.stop()
        try:
            info = read_pid() or {}
            if info.get("instance_id") == self.state.instance_id:
                os.unlink(pid_path())
        except (OSError, TypeError, ValueError):
            pass
        self._started = False

    def request_stop(self) -> None:
        self._stop.set()

    def run_forever(self) -> int:
        self.start()
        print("ClaudeLock 已启动")
        print("  代理:      http://%s:%d" % (self.cfg.proxy.host, self.proxy.port))
        print("  控制台:    http://%s:%d" % (self.cfg.control.host, self.control.port))
        print("  配置文件:  %s" % self.config_path)
        print("  日志:      %s" % log_path())
        print("  armed=%s  countries=%s  asns=%s  quorum=%d  ttl=%ss"
              % (
                  self.state.armed,
                  ",".join(self.cfg.expected.countries) or "-",
                  ",".join(self.cfg.expected.asns) or "-",
                  self.cfg.probes.quorum,
                  self.cfg.probes.ttl_seconds,
              ))
        print("按 Ctrl-C 停止。")

        def _handle(signum, _frame):
            self.state.log_event("stop", "收到信号 %s" % signum)
            self._stop.set()

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, _handle)
            except (ValueError, OSError):
                pass

        try:
            while not self._stop.wait(0.5):
                pass
        finally:
            self.stop()
        return 0


def setup_logging(level: str = "INFO", to_file: bool = True) -> None:
    root = logging.getLogger("claudelock")
    root.setLevel(getattr(logging, str(level).upper(), logging.INFO))
    root.handlers = []
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    stream = logging.StreamHandler(sys.stderr)
    stream.setFormatter(formatter)
    root.addHandler(stream)
    if to_file and util.home_dir():
        try:
            util.ensure_home()
            handler = logging.FileHandler(log_path(), encoding="utf-8")
            handler.setFormatter(formatter)
            root.addHandler(handler)
        except OSError:
            pass
