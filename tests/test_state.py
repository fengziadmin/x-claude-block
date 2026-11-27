import socket
import unittest

from claudelock.config import Config
from claudelock.state import GuardState
from claudelock.testing import FakeProbeSource, FixedNetState


class Clock:
    def __init__(self, value=1000.0):
        self.value = value

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += seconds


def make_state(mode="ca", arm=True, ttl=10.0):
    cfg = Config.from_dict(
        {
            "expected": {"countries": ["CA"], "blocked_countries": ["CN"], "asns": ["AS812"]},
            "probes": {"quorum": 2, "ttl_seconds": ttl, "interval_seconds": 2},
            "proxy": {"port": 0},
            "control": {"port": 0},
            "arm_on_start": arm,
        }
    )
    probes = FakeProbeSource(mode)
    net = FixedNetState()
    clock = Clock()
    state = GuardState(cfg, probe_fn=probes, netstate_fn=net, clock=clock, persist=False)
    return state, probes, net, clock


class StateTest(unittest.TestCase):
    def test_cache_reuse_and_expiry(self):
        state, probes, _, clock = make_state()
        first = state.refresh(force=True)
        self.assertTrue(first.ok)
        self.assertEqual(probes.calls, 1)
        clock.advance(3)
        again = state.ensure_verdict()
        self.assertTrue(again.ok)
        self.assertEqual(probes.calls, 1, "fresh verdict must be reused")
        clock.advance(8)
        fresh = state.ensure_verdict()
        self.assertTrue(fresh.ok)
        self.assertEqual(probes.calls, 2, "expired verdict must be re-probed")

    def test_disarmed_blocks_without_probing(self):
        state, probes, _, _ = make_state(arm=False)
        verdict = state.ensure_verdict()
        self.assertFalse(verdict.ok)
        self.assertIn("未启用", verdict.reason)
        self.assertEqual(probes.calls, 0)

    def test_pause_blocks_then_auto_resumes(self):
        state, probes, _, clock = make_state()
        state.refresh(force=True)
        state.pause(1.0)
        blocked = state.ensure_verdict()
        self.assertFalse(blocked.ok)
        self.assertIn("暂停", blocked.reason)
        clock.advance(61)
        resumed = state.ensure_verdict()
        self.assertTrue(resumed.ok)
        self.assertGreaterEqual(probes.calls, 2)

    def test_immediate_block_after_failover(self):
        state, probes, _, _ = make_state()
        self.assertTrue(state.refresh(force=True).ok)
        probes.set_mode("cn")
        bad = state.refresh(reason="failover", force=True)
        self.assertFalse(bad.ok)
        self.assertFalse(state.ensure_verdict().ok)

    def test_invalidate_bumps_epoch_and_closes_tunnels(self):
        state, probes, _, _ = make_state()
        state.refresh(force=True)
        left, right = socket.socketpair()
        tunnel_id = state.register_tunnel("example.test", 443, left, right)
        self.assertEqual(state.active_tunnel_count(), 1)
        epoch_before = state.snapshot()["epoch"]
        calls_before = state._probe_fn.calls
        state.invalidate("test change")
        self.assertEqual(state.snapshot()["epoch"], epoch_before + 1)
        self.assertEqual(state.active_tunnel_count(), 0)
        # The next request must re-probe instead of trusting the old verdict.
        self.assertTrue(state.ensure_verdict().ok)
        self.assertEqual(state._probe_fn.calls, calls_before + 1)
        for sock in (left, right):
            try:
                sock.close()
            except OSError:
                pass
        state.close_tunnels("cleanup")

    def test_network_signature_change_invalidates(self):
        state, _, net, clock = make_state()
        state.refresh(force=True)
        net.signature_override = "sig-changed"
        state._tick()  # watcher sees a new signature
        self.assertIsNone(state._verdict)
        self.assertEqual(state.snapshot()["epoch"], 1)
        self.assertTrue(state.ensure_verdict().ok)  # re-probe happens; network is still CA

    def test_arm_after_failover_reports_block(self):
        state, probes, _, _ = make_state(arm=False)
        probes.set_mode("cn")
        verdict = state.arm()
        self.assertFalse(verdict.ok)
        self.assertIn("CN", verdict.reason)

    def test_health_reports_state(self):
        state, _, _, _ = make_state()
        state.refresh(force=True)
        health = state.health()
        self.assertTrue(health["ok"])
        self.assertEqual(health["state"], "ok")
        state.pause(5)
        self.assertFalse(state.health()["ok"])


if __name__ == "__main__":
    unittest.main()
