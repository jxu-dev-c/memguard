from __future__ import annotations

import os
import unittest
from types import SimpleNamespace
from unittest import mock

from memguard import login_quit as lq

UID = os.getuid()
CFG = {"login_quit": {"enabled": True, "targets": [
    {"name": "VPN", "match": r"^/Applications/VPN\.app/", "vpn_bundle_id": "x.vpn"}]}}


def _p(age, args, uid=UID):
    return SimpleNamespace(uid=uid, age_seconds=age, args=args, effective_mem_mb=100.0)


class LoginQuitTests(unittest.TestCase):
    def _run(self, login=300, app=295, vpn=False, front=None, cfg=CFG, marker_uid=UID, **kw):
        procs = {10: _p(login, "/usr/libexec/UserEventAgent (Aqua)", marker_uid),
                 20: _p(app, "/Applications/VPN.app/Contents/MacOS/VPN"),
                 30: _p(app, "/usr/bin/other")}
        sent = []
        with mock.patch.object(lq, "vpn_may_be_active", lambda b: vpn), mock.patch.object(
            lq, "_send_signal", lambda pids, sig: sent.extend(pids)
        ), mock.patch.object(lq, "_wait_for_exit", lambda pids, timeout_sec: []), mock.patch.object(
            lq, "append_history", lambda e: None
        ):
            lq.tick(cfg, procs, 1e6, front, **kw)
        return sent

    def test_quits_only_the_autostarted_target(self) -> None:
        self.assertEqual(self._run(), [20])

    def test_left_alone(self) -> None:
        self.assertEqual(self._run(app=100), [], "opened manually later")
        self.assertEqual(self._run(vpn=True), [], "VPN active")
        self.assertEqual(self._run(front=20), [], "frontmost")
        self.assertEqual(self._run(login=1000, app=995), [], "long after login")
        self.assertEqual(self._run(login=25, app=20), [], "still launching")
        self.assertEqual(self._run(marker_uid=UID + 1), [], "no login marker")
        self.assertEqual(self._run(cfg={}), [], "disabled")
        self.assertEqual(self._run(dry_run=True), [], "dry run")

    def test_vpn_status(self) -> None:
        line = '* ({})   ID VPN (x.vpn) "VPN" [VPN:x.vpn]\n* (Connected) ID VPN (other) "O" [VPN:other]\n'
        for status, rc, want in (("Disconnected", 0, False), ("Connected", 0, True),
                                 ("Connecting", 0, True), ("Disconnected", 1, True)):
            with mock.patch.object(lq.subprocess, "run",
                                   return_value=SimpleNamespace(returncode=rc, stdout=line.format(status))):
                self.assertEqual(lq.vpn_may_be_active("x.vpn"), want)


if __name__ == "__main__":
    unittest.main()
