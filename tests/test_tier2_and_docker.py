from __future__ import annotations

import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from memguard import docker_idle
from memguard.detector import ActionPlan, MemoryDetector
from memguard.executor import ActionExecutor
from memguard.state import StateStore


def _state(tmp: str) -> StateStore:
    return StateStore(Path(tmp) / "state.json")


class Tier2OptionTests(unittest.TestCase):
    def _detect(self, user_state: str, **opts):
        cfg = {"tier2_respawn_agents": {"targets": [
            {"name": "leaky", "match": "/leaky$", "max_mem_mb": 100, **opts}]}}
        proc = SimpleNamespace(uid=501, args="/x/leaky", effective_mem_mb=500.0, cmprs_mb=400.0)
        det = MemoryDetector(cfg, current_uid=501, self_pid=1)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(
            det, "is_protected_process", return_value=False
        ):
            return det._detect_tier2(
                now=1e6, procs={50: proc}, gui_by_pid={}, activity=None, state=_state(tmp),
                self_lineage=set(), claimed_pids=set(), user_state=user_state)

    def test_active_user_blocks_unless_any_state(self) -> None:
        self.assertEqual(self._detect("ACTIVE"), [])
        self.assertEqual(len(self._detect("ACTIVE", any_state=True)), 1)

    def test_force_kill_selects_method(self) -> None:
        self.assertEqual(self._detect("IDLE")[0].method, "sigterm")
        self.assertEqual(self._detect("IDLE", force_kill=True)[0].method, "sigterm_kill_tree")

    def test_stubborn_process(self) -> None:
        code = "import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);print(1,flush=True);time.sleep(60)"
        p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE)
        try:
            p.stdout.readline()
            with tempfile.TemporaryDirectory() as tmp, mock.patch(
                "memguard.executor._pid_alive", side_effect=lambda _pid: p.poll() is None
            ):
                st = _state(tmp)
                ex = ActionExecutor({}, st)

                def plan(method: str) -> ActionPlan:
                    return ActionPlan(2, "tier2:" + method, "x", [p.pid], 1, 1, method, "", cooldown_seconds=60)

                self.assertFalse(ex.execute_one(plan("sigterm")).succeeded)
                self.assertTrue(st.in_cooldown("tier2:sigterm", 60))  # failure cools down
                self.assertTrue(ex.execute_one(plan("sigterm_kill_tree")).succeeded)
            self.assertEqual(p.wait(), -signal.SIGKILL)
        finally:
            p.kill()
            p.wait()
            p.stdout.close()


class DockerIdleTests(unittest.TestCase):
    CFG = {"docker_idle": {"enabled": True, "idle_minutes": 30, "check_interval_seconds": 300}}

    def _run(self, busy=lambda t: False, pid=lambda t: "1", times=range(0, 2401, 60), cfg=None):
        state, stops, clock = SimpleNamespace(data={}), [], [0]
        with mock.patch.object(docker_idle, "backend_pid", lambda: pid(clock[0])), mock.patch.object(
            docker_idle, "is_busy", lambda: busy(clock[0])
        ), mock.patch.object(
            docker_idle, "stop_docker", lambda: stops.append(clock[0]) or True
        ), mock.patch.object(docker_idle, "append_history", lambda e: None):
            for t in times:
                clock[0] = t
                docker_idle.tick(self.CFG if cfg is None else cfg, state, 1e6 + t)
        return stops

    def test_stops_after_idle_period(self) -> None:
        self.assertEqual(self._run(), [1800])

    def test_not_stopped(self) -> None:
        self.assertEqual(self._run(busy=lambda t: True), [])
        self.assertEqual(self._run(busy=lambda t: t == 900), [])
        self.assertEqual(self._run(pid=lambda t: "1" if t < 900 else "2"), [])
        self.assertEqual(self._run(pid=lambda t: None), [])
        self.assertEqual(self._run(times=[0, 300, 600, 9000, 9300]), [])
        self.assertEqual(self._run(cfg={}), [])

    def test_query_error_counts_as_busy(self) -> None:
        with mock.patch.object(docker_idle, "_pgrep", lambda *a: [] if "-x" in a else ["9"]):
            for code, out, busy in ((0, "", False), (0, "abc\n", True), (1, "", True)):
                with mock.patch.object(docker_idle.subprocess, "run",
                                       return_value=SimpleNamespace(returncode=code, stdout=out)):
                    self.assertEqual(docker_idle.is_busy(), busy)
            with mock.patch.object(docker_idle.subprocess, "run", side_effect=subprocess.TimeoutExpired("d", 20)):
                self.assertTrue(docker_idle.is_busy())


if __name__ == "__main__":
    unittest.main()
