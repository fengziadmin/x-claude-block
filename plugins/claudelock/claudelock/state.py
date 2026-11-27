"""Guard state machine.

``GuardState`` owns:

* the current verdict and its epoch (bumped on any local network change),
* arming / pausing,
* the maintenance loop (re-probe, detect network changes, re-validate tunnels),
* the live tunnel registry so a policy failure can tear down in-flight streams,
* an event ring buffer for the dashboard / CLI.

Everything here is fail-closed: a missing verdict, a stale verdict, a paused
guard or an exception all mean "block".
"""

from __future__ import annotations

import os
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable, Deque, Dict, List, Optional

from . import __version__, history, netstate, policy, util
from .config import Config
from .probes import ProbeReport, run_probes

ProbeFn = Callable[[], ProbeReport]
NetStateFn = Callable[[], netstate.NetState]
ClockFn = Callable[[], float]


@dataclass
class Tunnel:
    id: str
    host: str
    port: int
    client: Any
    upstream: Any
    started_at: float

    def to_dict(self, now: Optional[float] = None) -> Dict[str, Any]:
        return {
            "id": self.id,
            "host": self.host,
            "port": self.port,
            "started_at": self.started_at,
            "age_seconds": round((now or time.time()) - self.started_at, 1),
        }


class GuardState:
    def __init__(
        self,
        cfg: Config,
        probe_fn: Optional[ProbeFn] = None,
        netstate_fn: Optional[NetStateFn] = None,
        clock: ClockFn = time.time,
        persist: bool = True,
        pid: Optional[int] = None,
    ):
        self.cfg = cfg
        self._probe_fn: ProbeFn = probe_fn or (lambda: run_probes(self.cfg))
        self._netstate_fn: NetStateFn = netstate_fn or netstate.collect
        self._clock = clock
        self._persist = persist
        self._pid = pid or os.getpid()
        self.instance_id = uuid.uuid4().hex

        self._lock = threading.RLock()
        self._refresh_lock = threading.Lock()
        self._tunnels_lock = threading.Lock()
        self._events: Deque[Dict[str, Any]] = deque(maxlen=max(50, cfg.event_buffer))
        self._tunnels: Dict[str, Tunnel] = {}

        self._verdict: Optional[policy.Verdict] = None
        self._epoch = 0
        self._armed = bool(cfg.arm_on_start)
        self._paused_until: Optional[float] = None
        self._started_at = self._clock()
        self._last_probe_at = 0.0
        self._last_net_check = 0.0
        self._last_net_signature: Optional[str] = None
        self._last_revalidate = 0.0
        self._status_written_at = 0.0
        self._counters = {"allowed": 0, "blocked": 0, "tunnels_closed": 0}
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._status_path = os.path.join(util.home_dir(), "status.json")

        self.log_event("start", "guard 启动，armed=%s" % self._armed)

    # ------------------------------------------------------------- lifecycle
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._maintenance, name="claudelock-maintenance", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3.0)
        self.close_tunnels("guard 停止")
        self._write_status(force=True)

    def _maintenance(self) -> None:
        first = True
        while not self._stop.wait(1.0):
            try:
                self._tick(first=first)
            except Exception as exc:  # noqa: BLE001 - a broken tick must not kill the guard
                self.log_event("error", "维护循环异常: %s: %s" % (type(exc).__name__, exc))
            first = False

    def _tick(self, first: bool = False) -> None:
        now = self._clock()
        # 1) local network change -> invalidate immediately and tear down tunnels
        if first or now - self._last_net_check >= 2.0:
            self._last_net_check = now
            current = self._netstate_fn()
            with self._lock:
                previous = self._last_net_signature
                self._last_net_signature = current.signature
            if previous is not None and previous != current.signature:
                self.invalidate(
                    "本机网络状态变化（%s -> %s）" % (previous, current.signature),
                    detail=netstate.describe(current),
                )
            elif first and not self._armed_now():
                self.log_event("info", "guard 处于 disarmed/暂停状态，不发起出口探测")

        # 2) periodic re-probe (this is what catches upstream failover)
        if self._armed_now() and (first or now - self._last_probe_at >= self.cfg.probes.interval_seconds):
            self.refresh(reason="interval")

        # 3) re-validate live tunnels between probes
        if self._armed_now() and now - self._last_revalidate >= self.cfg.tunnel_revalidate_seconds:
            self._last_revalidate = now
            if self.active_tunnel_count() > 0:
                verdict = self.ensure_verdict()
                if not verdict.ok:
                    self.close_tunnels("周期校验失败: %s" % verdict.reason)

        # 4) heartbeat status file + auto-resume event
        if now - self._status_written_at >= 5.0:
            self._write_status()

    # --------------------------------------------------------------- verdicts
    def _armed_now(self) -> bool:
        with self._lock:
            if not self._armed:
                return False
            if self._paused_until is not None:
                if self._clock() < self._paused_until:
                    return False
                self._paused_until = None
                self.log_event("resume", "暂停已到期，自动恢复锁定")
            return True

    def ensure_verdict(self) -> policy.Verdict:
        now = self._clock()
        with self._lock:
            if not self._armed:
                return policy.blocked("guard 未启用（disarmed）：所有外发请求被阻断", self.cfg)
            if self._paused_until is not None and now < self._paused_until:
                return policy.blocked(
                    "guard 已暂停至 %s：所有外发请求被阻断" % util.iso(self._paused_until), self.cfg
                )
            verdict = self._verdict
            if (
                verdict is not None
                and verdict.ok
                and verdict.epoch == self._epoch
                and now < verdict.expires_at
            ):
                return verdict
        # Another thread may already be probing.  Wait for it (bounded), then
        # reuse its verdict instead of firing a second probe.
        wait = self.cfg.probes.timeout_seconds + 3.0
        if not self._refresh_lock.acquire(timeout=wait):
            return policy.blocked("网络校验超时（%.1fs），fail-closed 阻断" % wait, self.cfg)
        try:
            now = self._clock()
            with self._lock:
                verdict = self._verdict
                if (
                    verdict is not None
                    and verdict.ok
                    and verdict.epoch == self._epoch
                    and now < verdict.expires_at
                ):
                    return verdict
            return self._refresh_locked("request", force=False)
        finally:
            self._refresh_lock.release()

    def refresh(self, reason: str = "manual", force: bool = False) -> policy.Verdict:
        with self._refresh_lock:
            return self._refresh_locked(reason, force)

    def _refresh_locked(self, reason: str, force: bool) -> policy.Verdict:
        now = self._clock()
        with self._lock:
            epoch = self._epoch
            current = self._verdict
            if (
                not force
                and current is not None
                and current.epoch == epoch
                and now < current.expires_at
                and (now - current.checked_at) < 0.5
            ):
                return current

        report: Optional[ProbeReport] = None
        net: Optional[netstate.NetState] = None
        try:
            net = self._netstate_fn()
            report = self._probe_fn()
            verdict = policy.evaluate(self.cfg, report, net)
        except Exception as exc:  # noqa: BLE001 - fail closed
            verdict = policy.blocked(
                "校验过程异常（fail-closed）: %s: %s" % (type(exc).__name__, exc), self.cfg
            )

        finished = self._clock()
        with self._lock:
            if epoch != self._epoch:
                self.log_event("verdict", "验证期间本机网络发生变化，丢弃过期结果")
                return policy.blocked("网络刚发生变化，尚未完成重新验证（fail-closed）", self.cfg)
            verdict.epoch = epoch
            verdict.checked_at = finished
            verdict.expires_at = finished + self.cfg.probes.ttl_seconds
            if report is not None:
                verdict.report = report
            if net is not None:
                verdict.netstate = net
            self._verdict = verdict
            self._last_probe_at = finished
            if net is not None:
                self._last_net_signature = net.signature
            self.log_event(
                "verdict_pass" if verdict.ok else "verdict_block",
                "%s（%s）" % (verdict.reason, reason),
            )
        self._write_status()
        if not verdict.ok:
            # Tear down live streams immediately instead of waiting for the
            # next maintenance tick: an already-open tunnel must not keep
            # sending after the egress identity changed.
            self.close_tunnels("判定失败: %s" % verdict.reason)
        return verdict

    def invalidate(self, reason: str, detail: Optional[str] = None) -> None:
        with self._lock:
            self._epoch += 1
            self._verdict = None
            self.log_event("network", reason, detail=detail)
        self.close_tunnels(reason)
        self._write_status()

    # ------------------------------------------------------------------ arm
    def arm(self) -> policy.Verdict:
        with self._lock:
            self._armed = True
            self._paused_until = None
            self.log_event("arm", "guard 已上锁")
        self._write_status()
        return self.refresh(reason="lock", force=True)

    def pause(self, minutes: float = 5.0, note: str = "") -> float:
        with self._lock:
            self._paused_until = self._clock() + max(0.0, minutes * 60.0)
            until = self._paused_until
            self.log_event("pause", "guard 暂停 %.0f 分钟%s" % (minutes, ("：" + note) if note else ""))
        self.close_tunnels("guard 暂停")
        self._write_status()
        return until

    def resume(self) -> policy.Verdict:
        with self._lock:
            self._paused_until = None
            self._armed = True
            self.log_event("resume", "guard 手动恢复锁定")
        return self.refresh(reason="resume", force=True)

    @property
    def armed(self) -> bool:
        return self._armed_now()

    # -------------------------------------------------------------- tunnels
    def register_tunnel(self, host: str, port: int, client: Any, upstream: Any) -> str:
        tunnel = Tunnel(
            id=uuid.uuid4().hex[:10],
            host=host,
            port=port,
            client=client,
            upstream=upstream,
            started_at=self._clock(),
        )
        with self._tunnels_lock:
            self._tunnels[tunnel.id] = tunnel
        return tunnel.id

    def unregister_tunnel(self, tunnel_id: str) -> None:
        with self._tunnels_lock:
            self._tunnels.pop(tunnel_id, None)

    def active_tunnel_count(self) -> int:
        with self._tunnels_lock:
            return len(self._tunnels)

    def close_tunnels(self, reason: str) -> int:
        with self._tunnels_lock:
            tunnels = list(self._tunnels.values())
            self._tunnels.clear()
        for tunnel in tunnels:
            for sock in (tunnel.client, tunnel.upstream):
                try:
                    sock.shutdown(2)
                except Exception:
                    pass
                try:
                    sock.close()
                except Exception:
                    pass
        if tunnels:
            with self._lock:
                self._counters["tunnels_closed"] += len(tunnels)
            self.log_event("tunnel_close", "主动关闭 %d 条外发连接：%s" % (len(tunnels), reason))
            self._write_status()
        return len(tunnels)

    # ------------------------------------------------------------- counters
    def record_allowed(self, host: str, port: int) -> None:
        with self._lock:
            self._counters["allowed"] += 1
        self.log_event("allow", "放行 %s:%d" % (host, port))

    def record_blocked(self, host: str, port: int, reason: str, *, intercepted: bool = True) -> None:
        with self._lock:
            self._counters["blocked"] += 1
        target = "[%s]:%d" % (host, port) if ":" in host else "%s:%d" % (host, port)
        self.log_event("block", "阻断 %s —— %s" % (target, reason))
        if self._persist and intercepted:
            history.record("proxy", target, reason)

    # --------------------------------------------------------------- status
    def _state_label(self, verdict: Optional[policy.Verdict], now: float) -> str:
        with self._lock:
            if not self._armed:
                return "disarmed"
            if self._paused_until is not None and now < self._paused_until:
                return "paused"
        if verdict is None:
            return "verifying"
        if not verdict.ok:
            return "blocked"
        if verdict.epoch != self._epoch or now >= verdict.expires_at:
            return "stale"
        return "ok"

    def snapshot(self) -> Dict[str, Any]:
        now = self._clock()
        with self._lock:
            verdict = self._verdict
            armed = self._armed and not (self._paused_until is not None and now < self._paused_until)
            paused_until = self._paused_until if (self._paused_until or 0) > now else None
            epoch = self._epoch
            counters = dict(self._counters)
            events = list(self._events)[-30:]
            started_at = self._started_at
            last_probe = self._last_probe_at
        state = self._state_label(verdict, now)
        verdict_payload = verdict.to_dict() if verdict else None
        if verdict is not None:
            verdict_payload["age_seconds"] = round(now - verdict.checked_at, 1)
            verdict_payload["fresh"] = (
                verdict.epoch == epoch and now < verdict.expires_at and state in ("ok", "blocked")
            )
        with self._tunnels_lock:
            tunnels = [t.to_dict(now) for t in self._tunnels.values()]
        return {
            "product": "claudelock",
            "version": __version__,
            "pid": self._pid,
            "instance_id": self.instance_id,
            "started_at": started_at,
            "now": now,
            "uptime_seconds": round(now - started_at, 1),
            "state": state,
            "armed": armed,
            "paused_until": paused_until,
            "epoch": epoch,
            "verdict": verdict_payload,
            "last_probe_at": last_probe or None,
            "counters": counters,
            "tunnels": tunnels,
            "events": events,
            "config": {
                "proxy": "%s:%d" % (self.cfg.proxy.host, self.cfg.proxy.port),
                "control": "%s:%d" % (self.cfg.control.host, self.cfg.control.port),
                "countries": self.cfg.expected.countries,
                "blocked_countries": self.cfg.expected.blocked_countries,
                "asns": self.cfg.expected.asns,
                "org_contains": self.cfg.expected.org_contains,
                "ip_prefixes": self.cfg.expected.ip_prefixes,
                "wifi_ssids": self.cfg.expected.wifi_ssids,
                "dns_servers": self.cfg.expected.dns_servers,
                "ttl_seconds": self.cfg.probes.ttl_seconds,
                "interval_seconds": self.cfg.probes.interval_seconds,
                "quorum": self.cfg.probes.quorum,
                "fail_closed": self.cfg.probes.fail_closed,
            },
        }

    def health(self) -> Dict[str, Any]:
        snapshot = self.snapshot()
        verdict = snapshot.get("verdict") or {}
        state = snapshot["state"]
        reason = verdict.get("reason") or "尚未完成首次网络验证"
        if state == "paused":
            reason = "guard 已暂停（期间仍全部阻断）：%s" % reason
        elif state == "disarmed":
            reason = "guard 未上锁：所有外发被阻断"
        elif state == "verifying":
            reason = "尚未完成首次网络验证（fail-closed 阻断）"
        elif state == "stale":
            reason = "网络判定已过期，正在重新校验（期间阻断）：%s" % reason
        return {
            "ok": state == "ok",
            "state": state,
            "reason": reason,
            "checked_at": verdict.get("checked_at"),
            "age_seconds": verdict.get("age_seconds"),
            "egress": verdict.get("egress") or {},
            "epoch": snapshot["epoch"],
            "armed": snapshot["armed"],
        }

    def _write_status(self, force: bool = False) -> None:
        if not self._persist:
            return
        now = self._clock()
        if not force and now - self._status_written_at < 0.2:
            return
        self._status_written_at = now
        try:
            util.write_json(self._status_path, self.snapshot())
        except Exception:
            pass

    # --------------------------------------------------------------- events
    def log_event(self, kind: str, message: str, detail: Optional[str] = None) -> None:
        event = {
            "ts": self._clock(),
            "kind": kind,
            "message": message,
            "detail": detail,
        }
        with self._lock:
            if self._events.maxlen != max(50, self.cfg.event_buffer):
                self._events = deque(self._events, maxlen=max(50, self.cfg.event_buffer))
            self._events.append(event)

    def events(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._events)

    # --------------------------------------------------------------- reload
    def reload_config(self, cfg: Config) -> None:
        with self._lock:
            self.cfg = cfg
        self.invalidate("配置已重载")


def load_status_file() -> Optional[Dict[str, Any]]:
    return util.read_json(os.path.join(util.home_dir(), "status.json"), None)
