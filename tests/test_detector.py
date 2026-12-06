from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from memguard.detector import MemoryDetector
from memguard.state import StateStore
from memguard.telemetry import (
    GuiAppInfo,
    MemorySnapshot,
    ProcessInfo,
    UserActivity,
    parse_cputime_seconds,
    parse_etime_seconds,
    parse_size_mb,
)


def _sample_config() -> dict:
    cfg_path = Path(__file__).resolve().parent.parent / "config.example.json"
    with cfg_path.open("r", encoding="utf-8") as f:
        cfg = json.load(f)
    # Add user-specific tier0/tier3 items to test realistic rules
    cfg["tier0_protected"]["bundle_ids"].extend(
        ["com.surfshark.vpnclient.macos.direct", "com.radiosilenceapp.RadioSilence"]
    )
    cfg["tier0_protected"]["process_patterns"].extend(
        ["local-ai-proxy", "local-dev-web", "custom-worker", "Surfshark", "com.radiosilenceapp"]
    )
    cfg["tier3_idle_gui_apps"]["targets"].extend(
        [
            {
                "bundle_id": "com.crystalidea.macsfancontrol",
                "name": "Macs Fan Control",
                "min_idle_hours": 24,
                "min_mem_mb": 80,
                "method": "sigterm",
            },
            {
                "bundle_id": "pro.betterdisplay.BetterDisplay",
                "name": "BetterDisplay",
                "min_idle_hours": 24,
                "min_mem_mb": 90,
                "method": "sigterm",
            },
        ]
    )
    return cfg


def _mem(pressure: int = 2, swap_used: float = 4500.0) -> MemorySnapshot:
    return MemorySnapshot(
        timestamp=1_700_000_000.0,
        total_ram_mb=16384.0,
        pressure_level=pressure,
        free_mb=300.0,
        active_mb=3000.0,
        inactive_mb=3000.0,
        wired_mb=4000.0,
        compressor_mb=5000.0,
        stored_compressed_mb=20000.0,
        swap_total_mb=6144.0,
        swap_used_mb=swap_used,
        swap_free_mb=max(0.0, 6144.0 - swap_used),
    )


def _proc(
    pid: int,
    ppid: int = 1,
    uid: int = 501,
    tty: str = "??",
    age: int = 100000,
    cpu: float = 10.0,
    mem_mb: float = 200.0,
    cmprs_mb: float = 100.0,
    args: str = "/usr/bin/dummy",
) -> ProcessInfo:
    return ProcessInfo(
        pid=pid,
        ppid=ppid,
        pgid=pid,
        uid=uid,
        tty=tty,
        age_seconds=age,
        cpu_seconds=cpu,
        rss_mb=mem_mb,
        mem_mb=mem_mb,
        cmprs_mb=cmprs_mb,
        args=args,
    )


class TelemetryParserTests(unittest.TestCase):
    def test_parse_size_mb(self) -> None:
        self.assertAlmostEqual(parse_size_mb("1695M"), 1695.0)
        self.assertAlmostEqual(parse_size_mb("245M+"), 245.0)
        self.assertAlmostEqual(parse_size_mb("2G"), 2048.0)
        self.assertAlmostEqual(parse_size_mb("512K"), 0.5)
        self.assertAlmostEqual(parse_size_mb("0B"), 0.0)

    def test_parse_etime_seconds(self) -> None:
        self.assertEqual(parse_etime_seconds("05:14"), 314)
        self.assertEqual(parse_etime_seconds("12:32:07"), 12 * 3600 + 32 * 60 + 7)
        self.assertEqual(parse_etime_seconds("2-16:53:21"), 2 * 86400 + 16 * 3600 + 53 * 60 + 21)

    def test_parse_cputime_seconds(self) -> None:
        self.assertAlmostEqual(parse_cputime_seconds("0:01.23"), 1.23)
        self.assertAlmostEqual(parse_cputime_seconds("123:45.50"), 123 * 60 + 45.50)
        self.assertAlmostEqual(parse_cputime_seconds("1-02:03:04"), 86400 + 7200 + 180 + 4)


class DetectorPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.state = StateStore(Path(self.tmpdir.name) / "state.json")
        self.cfg = _sample_config()
        self.now = 1_700_000_000.0

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_tier0_protected_never_selected(self) -> None:
        procs = {
            100: _proc(100, args="/Applications/Docker.app/Contents/MacOS/Docker", mem_mb=900),
            101: _proc(101, args="/opt/homebrew/bin/local-ai-proxy", mem_mb=500),
            102: _proc(102, args="/usr/local/bin/local-dev-web --port 4096", mem_mb=600),
            103: _proc(103, args="/Applications/Surfshark.app/Contents/MacOS/Surfshark", mem_mb=400),
            104: _proc(104, args="/Applications/Raycast.app/Contents/MacOS/Raycast", mem_mb=400),
            105: _proc(105, args="/Applications/1Password.app/Contents/MacOS/1Password", mem_mb=400),
        }
        gui = [
            GuiAppInfo("Docker", "com.docker.docker", 100, "Foreground"),
            GuiAppInfo("Surfshark", "com.surfshark.vpnclient.macos.direct", 103, "Foreground"),
            GuiAppInfo("Raycast", "com.raycast.macos", 104, "UIElement"),
            GuiAppInfo("1Password", "com.1password.1password", 105, "Foreground"),
        ]
        # Mark them idle for 100 hours & locked
        for g in gui:
            self.state.data["app_last_active"][g.bundle_id] = self.now - 100 * 3600
        activity = UserActivity(
            hid_idle_seconds=3600,
            screen_locked=True,
            media_or_meeting_active=False,
            frontmost_bundle_id=None,
            frontmost_name=None,
            frontmost_pid=None,
        )
        detector = MemoryDetector(self.cfg, current_uid=501, self_pid=99999, tcp_check_fn=lambda _: False)
        actions = detector.detect(self.now, _mem(pressure=4, swap_used=6500), activity, procs, gui, self.state)
        self.assertEqual(actions, [])

    def test_tier1_orphan_headless_browser_detected_and_active_cdp_protected(self) -> None:
        procs = {
            # Orphaned agent-browser + Chrome for Testing tree (age 50h, ppid=1, zero CPU)
            200: _proc(200, ppid=1, age=50 * 3600, cpu=5.0, mem_mb=20, args="/Users/u/.npm/agent-browser-darwin-arm64"),
            201: _proc(201, ppid=200, age=50 * 3600, cpu=10.0, mem_mb=150, args="/Users/u/.agent-browser/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing"),
            202: _proc(202, ppid=201, age=50 * 3600, cpu=12.0, mem_mb=1200, cmprs_mb=1100, args="/Users/u/.agent-browser/Google Chrome for Testing.app/Contents/Helpers/Google Chrome for Testing Helper (Renderer)"),
            # Orphan crashpad for that app
            203: _proc(203, ppid=1, age=50 * 3600, cpu=0.1, mem_mb=2, args="/Users/u/.agent-browser/Google Chrome for Testing.app/Contents/Helpers/chrome_crashpad_handler"),
            # Young headless browser (10 min old -> must NOT be killed)
            300: _proc(300, ppid=1, age=600, cpu=1.0, mem_mb=300, args="/Users/u/.agent-browser/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing"),
        }
        for pid in (200, 201, 202, 203, 300):
            self.state.data["pid_cpu_snapshots"][str(pid)] = {
                "cpu": procs[pid].cpu_seconds,
                "zero_ticks": 5,
                "args_prefix": procs[pid].args[:80],
            }
        self.state.data["last_tick_ts"] = self.now - 60

        activity = UserActivity(5.0, False, False, "com.apple.Terminal", "Terminal", 900)

        # Case A: active CDP client -> tree 200..202 must be skipped
        det_active_cdp = MemoryDetector(
            self.cfg, current_uid=501, self_pid=99999, tcp_check_fn=lambda pids: 201 in pids
        )
        acts_cdp = det_active_cdp.detect(self.now, _mem(pressure=1, swap_used=500), activity, procs, [], self.state)
        self.assertEqual(acts_cdp, [])

        # Case B: no active CDP client -> tree 200..202 IS detected; young 300 is NOT
        det_idle_cdp = MemoryDetector(
            self.cfg, current_uid=501, self_pid=99999, tcp_check_fn=lambda _: False
        )
        acts = det_idle_cdp.detect(self.now, _mem(pressure=1, swap_used=500), activity, procs, [], self.state)
        self.assertEqual(len(acts), 1)
        self.assertEqual(acts[0].tier, 1)
        self.assertEqual(set(acts[0].pids), {200, 201, 202})
        self.assertAlmostEqual(acts[0].estimated_mem_mb, 1370.0)

    def test_media_assertion_blocks_tier2_and_tier3(self) -> None:
        procs = {
            400: _proc(400, mem_mb=250, args="/System/Library/Input Methods/SCIM.app/Contents/PlugIns/SCIM_Extension.appex/Contents/MacOS/SCIM_Extension"),
            401: _proc(401, mem_mb=300, args="/Applications/Notion.app/Contents/MacOS/Notion"),
        }
        gui = [GuiAppInfo("Notion", "notion.id", 401, "Foreground")]
        self.state.data["app_last_active"]["notion.id"] = self.now - 48 * 3600

        # User has been HID idle 30 mins, NOT locked, but watching video (media assertion active)
        activity = UserActivity(
            hid_idle_seconds=1800,
            screen_locked=False,
            media_or_meeting_active=True,
            frontmost_bundle_id="com.google.Chrome",
            frontmost_name="Google Chrome",
            frontmost_pid=800,
            active_assertions=["PreventUserIdleDisplaySleep"],
        )
        det = MemoryDetector(self.cfg, current_uid=501, self_pid=99999, tcp_check_fn=lambda _: False)
        actions = det.detect(self.now, _mem(pressure=2, swap_used=4500), activity, procs, gui, self.state)
        self.assertEqual(actions, [])

    def test_tier2_lock_requirement_and_cooldown(self) -> None:
        procs = {
            500: _proc(500, mem_mb=260, args="/Library/Application Support/Logitech/logioptionsplus_agent"),
            501: _proc(501, mem_mb=200, args="/System/Library/Input Methods/SCIM_Extension"),
        }
        det = MemoryDetector(self.cfg, current_uid=501, self_pid=99999, tcp_check_fn=lambda _: False)

        # IDLE (not locked): SCIM triggers, logioptionsplus_agent (require_locked=True) does NOT
        idle_act = UserActivity(600, False, False, "com.apple.Terminal", "Terminal", 900)
        acts_idle = det.detect(self.now, _mem(), idle_act, procs, [], self.state)
        keys_idle = {a.target_key for a in acts_idle}
        self.assertEqual(keys_idle, {"tier2:SCIM_Extension"})

        # LOCKED: both trigger; after marking cooldown on SCIM, only logioptionsplus_agent triggers
        self.state.mark_cooldown("tier2:SCIM_Extension", self.now)
        locked_act = UserActivity(600, True, False, None, None, None)
        acts_locked = det.detect(self.now + 10, _mem(), locked_act, procs, [], self.state)
        keys_locked = {a.target_key for a in acts_locked}
        self.assertEqual(keys_locked, {"tier2:logioptionsplus_agent"})

    def test_tier3_idle_gui_apps_including_betterdisplay_and_macsfancontrol(self) -> None:
        procs = {
            600: _proc(600, mem_mb=105, args="/Applications/Macs Fan Control.app/Contents/MacOS/Macs Fan Control"),
            601: _proc(601, mem_mb=110, args="/Applications/BetterDisplay.app/Contents/MacOS/BetterDisplay"),
            602: _proc(602, mem_mb=45, args="/System/Applications/Utilities/Activity Monitor.app/Contents/MacOS/Activity Monitor"),
        }
        gui = [
            GuiAppInfo("Macs Fan Control", "com.crystalidea.macsfancontrol", 600, "UIElement"),
            GuiAppInfo("BetterDisplay", "pro.betterdisplay.BetterDisplay", 601, "UIElement"),
            GuiAppInfo("Activity Monitor", "com.apple.ActivityMonitor", 602, "Foreground"),
        ]
        for g in gui:
            self.state.data["app_last_active"][g.bundle_id] = self.now - 30 * 3600

        det = MemoryDetector(self.cfg, current_uid=501, self_pid=99999, tcp_check_fn=lambda _: False)
        idle_act = UserActivity(1200, False, False, "com.apple.Terminal", "Terminal", 900)

        # Normal pressure + low swap -> Tier 3 should NOT trigger
        acts_low = det.detect(self.now, _mem(pressure=1, swap_used=1000), idle_act, procs, gui, self.state)
        self.assertEqual(acts_low, [])

        # Warning pressure -> all three Tier 3 apps trigger
        acts_high = det.detect(self.now, _mem(pressure=2, swap_used=4500), idle_act, procs, gui, self.state)
        bundles = {a.bundle_id for a in acts_high}
        self.assertEqual(
            bundles,
            {
                "com.crystalidea.macsfancontrol",
                "pro.betterdisplay.BetterDisplay",
                "com.apple.ActivityMonitor",
            },
        )

    def test_pause_blocks_automation(self) -> None:
        self.state.pause_for(30, now=self.now)
        self.assertTrue(self.state.is_paused(self.now + 60))
        self.assertFalse(self.state.is_paused(self.now + 31 * 60))
        self.state.resume()
        self.assertFalse(self.state.is_paused(self.now + 60))


if __name__ == "__main__":
    unittest.main()
