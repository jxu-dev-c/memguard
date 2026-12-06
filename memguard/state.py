from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .telemetry import GuiAppInfo, ProcessInfo, UserActivity, build_children_map, collect_subtree_pids


def default_app_dir() -> Path:
    return Path(
        os.environ.get(
            "MEMGUARD_HOME",
            str(Path.home() / "Library" / "Application Support" / "memguard"),
        )
    )


def default_log_dir() -> Path:
    return Path(
        os.environ.get(
            "MEMGUARD_LOG_DIR",
            str(Path.home() / "Library" / "Logs" / "memguard"),
        )
    )


def default_config_path() -> Path:
    return default_app_dir() / "config.json"


def default_state_path() -> Path:
    return default_app_dir() / "state.json"


def default_history_path() -> Path:
    return default_log_dir() / "history.jsonl"


def load_config(path: Optional[Path] = None) -> Dict[str, Any]:
    cfg_path = path or default_config_path()
    with cfg_path.open("r", encoding="utf-8") as f:
        return json.load(f)


class StateStore:
    """Atomic JSON state persistence for tracking idle durations, CPU deltas, and cooldowns."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = path or default_state_path()
        self.data: Dict[str, Any] = self._load()

    def _empty_state(self) -> Dict[str, Any]:
        return {
            "version": 1,
            "last_tick_ts": 0.0,
            "paused_until": 0.0,
            "app_last_active": {},      # bundle_id -> epoch_ts
            "app_cpu_totals": {},       # bundle_id -> cumulative cpu seconds
            "pid_cpu_snapshots": {},    # str(pid) -> {"cpu": float, "zero_ticks": int, "args_prefix": str}
            "cooldowns": {},            # key -> epoch_ts of last action
            "notifications": {},        # kind -> epoch_ts of last notification
        }

    def _load(self) -> Dict[str, Any]:
        if not self.path.exists():
            return self._empty_state()
        try:
            with self.path.open("r", encoding="utf-8") as f:
                loaded = json.load(f)
            base = self._empty_state()
            if isinstance(loaded, dict):
                base.update(loaded)
            return base
        except (OSError, ValueError):
            return self._empty_state()

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        with tmp.open("w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=2, sort_keys=True)
        os.replace(tmp, self.path)

    def is_paused(self, now: Optional[float] = None) -> bool:
        t = now if now is not None else time.time()
        return float(self.data.get("paused_until", 0.0)) > t

    def pause_for(self, minutes: float, now: Optional[float] = None) -> float:
        t = now if now is not None else time.time()
        until = t + max(0.0, minutes) * 60.0
        self.data["paused_until"] = until
        self.save()
        return until

    def resume(self) -> None:
        self.data["paused_until"] = 0.0
        self.save()

    def in_cooldown(self, key: str, cooldown_seconds: float, now: Optional[float] = None) -> bool:
        t = now if now is not None else time.time()
        last_ts = float(self.data.get("cooldowns", {}).get(key, 0.0))
        return (t - last_ts) < cooldown_seconds

    def mark_cooldown(self, key: str, now: Optional[float] = None) -> None:
        t = now if now is not None else time.time()
        self.data.setdefault("cooldowns", {})[key] = t

    def can_notify(self, kind: str, cooldown_seconds: float, now: Optional[float] = None) -> bool:
        t = now if now is not None else time.time()
        last_ts = float(self.data.get("notifications", {}).get(kind, 0.0))
        return (t - last_ts) >= cooldown_seconds

    def mark_notified(self, kind: str, now: Optional[float] = None) -> None:
        t = now if now is not None else time.time()
        self.data.setdefault("notifications", {})[kind] = t

    def update_observations(
        self,
        now: float,
        procs: Dict[int, ProcessInfo],
        gui_apps: List[GuiAppInfo],
        activity: UserActivity,
        cpu_active_delta_sec: float = 2.0,
    ) -> None:
        """Update per-PID CPU stall counters and per-app last_active timestamps."""
        # 1. Update per-PID zero-CPU-delta streak
        old_snaps: Dict[str, Any] = self.data.get("pid_cpu_snapshots", {})
        new_snaps: Dict[str, Any] = {}
        for pid, info in procs.items():
            key = str(pid)
            prefix = info.args[:80]
            prev = old_snaps.get(key)
            if prev and prev.get("args_prefix") == prefix:
                cpu_delta = info.cpu_seconds - float(prev.get("cpu", 0.0))
                if cpu_delta <= 0.15:
                    zero_ticks = int(prev.get("zero_ticks", 0)) + 1
                else:
                    zero_ticks = 0
            else:
                zero_ticks = 0
            new_snaps[key] = {
                "cpu": round(info.cpu_seconds, 2),
                "zero_ticks": zero_ticks,
                "args_prefix": prefix,
            }
        self.data["pid_cpu_snapshots"] = new_snaps

        # 2. Update GUI app last_active timestamps
        app_last_active: Dict[str, float] = self.data.setdefault("app_last_active", {})
        app_cpu_totals: Dict[str, float] = self.data.setdefault("app_cpu_totals", {})
        children_map = build_children_map(procs)

        # Group GUI apps by bundle_id (in case multiple instances exist)
        running_bundles: Dict[str, List[int]] = {}
        for app in gui_apps:
            running_bundles.setdefault(app.bundle_id, []).append(app.pid)

        for bid, root_pids in running_bundles.items():
            # Calculate aggregate CPU time across the app's process trees
            all_pids = set()
            for rpid in root_pids:
                for p in collect_subtree_pids(rpid, children_map):
                    all_pids.add(p)
            total_cpu = sum(procs[p].cpu_seconds for p in all_pids if p in procs)
            prev_cpu = app_cpu_totals.get(bid)

            is_front = activity.frontmost_bundle_id == bid and not activity.screen_locked
            cpu_busy = prev_cpu is not None and (total_cpu - prev_cpu) >= cpu_active_delta_sec

            if bid not in app_last_active:
                # First observation: initialize conservatively to now so freshly tracked apps
                # are not immediately considered idle for 24h.
                app_last_active[bid] = now
            elif is_front or cpu_busy:
                app_last_active[bid] = now

            app_cpu_totals[bid] = round(total_cpu, 2)

        # Clean stale bundles that are no longer running
        for bid in list(app_cpu_totals.keys()):
            if bid not in running_bundles:
                del app_cpu_totals[bid]
        for bid in list(app_last_active.keys()):
            if bid not in running_bundles:
                del app_last_active[bid]

        self.data["last_tick_ts"] = now

    def get_zero_cpu_ticks(self, pid: int) -> int:
        snap = self.data.get("pid_cpu_snapshots", {}).get(str(pid))
        return int(snap.get("zero_ticks", 0)) if snap else 0

    def get_app_idle_seconds(self, bundle_id: str, now: float) -> float:
        last = self.data.get("app_last_active", {}).get(bundle_id)
        if last is None:
            return 0.0
        return max(0.0, now - float(last))


def append_history(entry: Dict[str, Any], path: Optional[Path] = None) -> None:
    hist_path = path or default_history_path()
    hist_path.parent.mkdir(parents=True, exist_ok=True)
    with hist_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def read_history(days: int = 7, path: Optional[Path] = None) -> List[Dict[str, Any]]:
    hist_path = path or default_history_path()
    if not hist_path.exists():
        return []
    cutoff = time.time() - days * 86400.0
    entries: List[Dict[str, Any]] = []
    with hist_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                if float(item.get("timestamp", 0.0)) >= cutoff:
                    entries.append(item)
            except ValueError:
                continue
    return entries
