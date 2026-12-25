#!/usr/bin/env python3
from __future__ import annotations

import argparse
import collections
import datetime
import fcntl
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

# Ensure package import works whether invoked directly or via -m
_THIS_FILE = Path(__file__).resolve()
_PKG_PARENT = _THIS_FILE.parent.parent
if str(_PKG_PARENT) not in sys.path:
    sys.path.insert(0, str(_PKG_PARENT))

from memguard import __version__, docker_idle, login_quit
from memguard.detector import ActionPlan, MemoryDetector
from memguard.executor import ActionExecutor
from memguard.state import (
    StateStore,
    default_app_dir,
    default_config_path,
    default_history_path,
    default_log_dir,
    load_config,
    read_history,
)
from memguard.telemetry import (
    ProcessInfo,
    get_memory_snapshot,
    get_process_table,
    get_running_gui_apps,
    get_user_activity,
)


def _fmt_ts(ts: float) -> str:
    if not ts:
        return "never"
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def _launchagent_status() -> str:
    uid = os.getuid()
    try:
        proc = subprocess.run(
            ["launchctl", "print", f"gui/{uid}/org.local.memguard"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5.0,
            check=False,
        )
        if proc.returncode != 0:
            return "not loaded"
        for line in proc.stdout.splitlines():
            s = line.strip()
            if s.startswith("state ="):
                return f"loaded ({s.split('=', 1)[1].strip()})"
        return "loaded"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _group_top_consumers(
    procs: Dict[int, ProcessInfo],
    detector: MemoryDetector,
    gui_by_pid: Dict[int, Any],
    activity: Any,
    limit: int = 10,
) -> List[Tuple[str, int, float, float, str]]:
    groups: Dict[str, List[Any]] = collections.defaultdict(lambda: [0, 0.0, 0.0, False])
    self_lineage = {os.getpid()}
    for pid, info in procs.items():
        name = info.app_bundle_name
        if not name:
            if "Virtualization.VirtualMachine" in info.args:
                name = "Virtualization.VM"
            else:
                name = os.path.basename(info.args.split()[0])
        g = groups[name]
        g[0] += 1
        g[1] += info.effective_mem_mb
        g[2] += info.cmprs_mb
        if detector.is_protected_process(pid, procs, gui_by_pid, activity, self_lineage):
            g[3] = True

    rows: List[Tuple[str, int, float, float, str]] = []
    for name, (cnt, mem_mb, cmprs_mb, is_prot) in sorted(
        groups.items(), key=lambda kv: -kv[1][1]
    )[:limit]:
        badge = "PROTECTED" if is_prot else "managed"
        rows.append((name, cnt, mem_mb, cmprs_mb, badge))
    return rows


def cmd_status(cfg: Dict[str, Any], state: StateStore) -> int:
    mem = get_memory_snapshot()
    activity = get_user_activity()
    procs = get_process_table(include_top=True)
    gui_apps = get_running_gui_apps()
    gui_by_pid = {g.pid: g for g in gui_apps}

    idle_cfg = cfg.get("idle_policy", {})
    user_state = activity.state(
        int(idle_cfg.get("tier2_idle_seconds", 300)),
        bool(idle_cfg.get("respect_media_assertions", True)),
    )

    paused_str = "no"
    if state.is_paused():
        paused_str = f"yes (until {_fmt_ts(float(state.data.get('paused_until', 0.0)))})"

    print(f"memguard v{__version__} | LaunchAgent: {_launchagent_status()} | Paused: {paused_str}")
    print(f"Last tick : {_fmt_ts(float(state.data.get('last_tick_ts', 0.0)))}")
    print(
        f"Memory    : {mem.total_ram_mb/1024.0:.1f} GB RAM | Pressure: {mem.pressure_label} (level={mem.pressure_level}) | "
        f"Wired: {mem.wired_mb:.0f}M | Compressor: {mem.compressor_mb:.0f}M (stored {mem.stored_compressed_mb:.0f}M) | "
        f"Free: {mem.free_mb:.0f}M"
    )
    print(
        f"Swap      : {mem.swap_used_mb:.0f}M / {mem.swap_total_mb:.0f}M used (free {mem.swap_free_mb:.0f}M)"
    )
    print(
        f"User      : {user_state} | HID idle: {activity.hid_idle_seconds:.0f}s | "
        f"Locked: {activity.screen_locked} | Media/Meeting: {activity.media_or_meeting_active} | "
        f"Front: {activity.frontmost_name or 'unknown'} ({activity.frontmost_bundle_id or '-'})"
    )
    print("")
    print(f"{'TOP PROCESS GROUP':<34} {'PROCS':>5} {'MEM':>9} {'CMPRS':>9}  {'POLICY'}")
    print("-" * 72)
    detector = MemoryDetector(cfg)
    for name, cnt, mem_mb, cmprs_mb, badge in _group_top_consumers(
        procs, detector, gui_by_pid, activity, limit=12
    ):
        print(f"{name[:34]:<34} {cnt:>5} {mem_mb:>8.1f}M {cmprs_mb:>8.1f}M  {badge}")
    return 0


def _print_actions(actions: List[ActionPlan], header: str) -> None:
    print(header)
    if not actions:
        print("  (no actions scheduled)")
        return
    total_mem = sum(a.estimated_mem_mb for a in actions)
    total_cmprs = sum(a.estimated_cmprs_mb for a in actions)
    for a in actions:
        print(
            f"  [Tier {a.tier}] {a.name:<38} "
            f"est={a.estimated_mem_mb:>7.1f}M (cmprs={a.estimated_cmprs_mb:>6.1f}M) "
            f"pids={len(a.pids)} method={a.method}"
        )
        print(f"           reason: {a.reason}")
    print(
        f"Total estimated reclaim: {total_mem:.1f} MB (compressed: {total_cmprs:.1f} MB) across {len(actions)} action(s)"
    )


def _acquire_lock() -> Optional[Any]:
    lock_path = default_app_dir() / "memguard.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    f = lock_path.open("w")
    try:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return f
    except BlockingIOError:
        f.close()
        return None


def cmd_tick(cfg: Dict[str, Any], state: StateStore) -> int:
    lock = _acquire_lock()
    if lock is None:
        return 0
    try:
        now = time.time()
        mem = get_memory_snapshot()
        activity = get_user_activity()
        procs = get_process_table(include_top=True)
        gui_apps = get_running_gui_apps()

        state.update_observations(now, procs, gui_apps, activity)

        if state.is_paused(now):
            state.save()
            return 0

        detector = MemoryDetector(cfg)
        actions = detector.detect(
            now=now,
            mem=mem,
            activity=activity,
            procs=procs,
            gui_apps=gui_apps,
            state=state,
        )

        dry_run = bool(cfg.get("dry_run", False))
        executor = ActionExecutor(cfg, state)
        results = executor.execute_batch(actions, before_mem=mem, dry_run=dry_run, notify=True)
        try:
            for line in login_quit.tick(cfg, procs, now, activity.frontmost_pid, dry_run=dry_run):
                print(f"[{_fmt_ts(now)}] {line}")
        except Exception as exc:  # never let this rule break the main tick
            print(f"[{_fmt_ts(now)}] login quit error: {exc}", file=sys.stderr)
        try:
            msg = docker_idle.tick(cfg, state, now, dry_run=dry_run)
            if msg:
                print(f"[{_fmt_ts(now)}] {msg}")
        except Exception as exc:  # never let the Docker check break the main tick
            print(f"[{_fmt_ts(now)}] docker idle check error: {exc}", file=sys.stderr)
        state.save()

        if results:
            ok = sum(1 for r in results if r.succeeded)
            est = sum(r.action.estimated_mem_mb for r in results if r.succeeded)
            print(
                f"[{_fmt_ts(now)}] tick completed: {ok}/{len(results)} actions succeeded, "
                f"est_reclaimed={est:.1f}MB, dry_run={dry_run}"
            )
        return 0
    finally:
        lock.close()


def cmd_dry_run(cfg: Dict[str, Any], state: StateStore, tiers: Set[int], ignore_idle: bool) -> int:
    now = time.time()
    mem = get_memory_snapshot()
    activity = get_user_activity()
    procs = get_process_table(include_top=True)
    gui_apps = get_running_gui_apps()

    detector = MemoryDetector(cfg)
    actions = detector.detect(
        now=now,
        mem=mem,
        activity=activity,
        procs=procs,
        gui_apps=gui_apps,
        state=state,
        allowed_tiers=tiers,
        ignore_idle=ignore_idle,
        immediate_ancient=True,
    )
    idle_cfg = cfg.get("idle_policy", {})
    user_state = activity.state(
        int(idle_cfg.get("tier2_idle_seconds", 300)),
        bool(idle_cfg.get("respect_media_assertions", True)),
    )
    _print_actions(
        actions,
        f"Dry-run (pressure={mem.pressure_label}, swap={mem.swap_used_mb:.0f}M, user={user_state}, tiers={sorted(tiers)}):",
    )
    return 0


def cmd_run(cfg: Dict[str, Any], state: StateStore, tiers: Set[int], ignore_idle: bool) -> int:
    lock = _acquire_lock()
    if lock is None:
        print("Another memguard instance is currently running.", file=sys.stderr)
        return 1
    try:
        now = time.time()
        mem = get_memory_snapshot()
        activity = get_user_activity()
        procs = get_process_table(include_top=True)
        gui_apps = get_running_gui_apps()

        state.update_observations(now, procs, gui_apps, activity)
        detector = MemoryDetector(cfg)
        actions = detector.detect(
            now=now,
            mem=mem,
            activity=activity,
            procs=procs,
            gui_apps=gui_apps,
            state=state,
            allowed_tiers=tiers,
            ignore_idle=ignore_idle,
            immediate_ancient=True,
        )
        _print_actions(actions, f"Executing optimization (tiers={sorted(tiers)}):")
        if not actions:
            state.save()
            return 0

        executor = ActionExecutor(cfg, state)
        results = executor.execute_batch(actions, before_mem=mem, dry_run=False, notify=True)
        state.save()

        after_mem = get_memory_snapshot()
        ok = sum(1 for r in results if r.succeeded)
        reclaimed = sum(r.action.estimated_mem_mb for r in results if r.succeeded)
        print(
            f"\nDone: {ok}/{len(results)} succeeded | est reclaimed: {reclaimed:.1f} MB | "
            f"Compressor: {mem.compressor_mb:.0f}M -> {after_mem.compressor_mb:.0f}M | "
            f"Swap: {mem.swap_used_mb:.0f}M -> {after_mem.swap_used_mb:.0f}M"
        )
        return 0
    finally:
        lock.close()


def cmd_report(days: int) -> int:
    entries = read_history(days=days)
    if not entries:
        print(f"No optimization events recorded in the last {days} day(s).")
        return 0
    succeeded = [e for e in entries if e.get("succeeded")]
    total_mb = sum(float(e.get("estimated_mem_mb", 0.0)) for e in succeeded)
    by_tier: Dict[int, Tuple[int, float]] = {}
    for e in succeeded:
        t = int(e.get("tier", 0))
        cnt, mb = by_tier.get(t, (0, 0.0))
        by_tier[t] = (cnt + 1, mb + float(e.get("estimated_mem_mb", 0.0)))

    print(f"memguard report (last {days} day(s))")
    print(f"  Actions succeeded : {len(succeeded)} / {len(entries)}")
    print(f"  Est. reclaimed    : {total_mb:.1f} MB")
    for t in sorted(by_tier):
        cnt, mb = by_tier[t]
        print(f"    Tier {t}: {cnt} action(s), {mb:.1f} MB")
    print("\nRecent actions:")
    for e in entries[-15:]:
        ts = _fmt_ts(float(e.get("timestamp", 0.0)))
        status = "OK" if e.get("succeeded") else "FAIL"
        print(
            f"  {ts} [T{e.get('tier')}] {status:<4} {e.get('name', ''):<36} "
            f"{float(e.get('estimated_mem_mb', 0.0)):>7.1f}M"
        )
    return 0


def _parse_tier_arg(tier_arg: str) -> Set[int]:
    if tier_arg == "all":
        return {1, 2, 3}
    return {int(tier_arg)}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="memguard",
        description="Zero-disruption macOS background memory manager.",
    )
    parser.add_argument("--config", type=Path, default=None, help="Path to config.json")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("status", help="Show live memory status, LaunchAgent state, and top consumers")
    sub.add_parser("tick", help="Run one scheduled LaunchAgent evaluation cycle")

    p_dry = sub.add_parser("dry-run", help="Simulate optimization without touching any process")
    p_dry.add_argument("--tier", choices=["1", "2", "3", "all"], default="all")
    p_dry.add_argument("--ignore-idle", action="store_true", help="Simulate idle/locked state")

    p_run = sub.add_parser("run", help="Run on-demand optimization immediately")
    p_run.add_argument("--tier", choices=["1", "2", "3", "all"], default="all")
    p_run.add_argument("--ignore-idle", action="store_true", help="Allow Tier 2/3 while active")

    p_rep = sub.add_parser("report", help="Show historical reclaimed memory report")
    p_rep.add_argument("--days", type=int, default=7)

    p_pause = sub.add_parser("pause", help="Temporarily pause background automation")
    p_pause.add_argument("minutes", type=float, help="Minutes to pause")

    sub.add_parser("resume", help="Resume paused background automation")
    sub.add_parser("config", help="Show config, state, and log file paths")

    args = parser.parse_args(argv)

    if args.command == "config":
        print(f"App dir : {default_app_dir()}")
        print(f"Config  : {args.config or default_config_path()}")
        print(f"State   : {default_app_dir() / 'state.json'}")
        print(f"Logs    : {default_log_dir()}")
        print(f"History : {default_history_path()}")
        return 0

    if args.command == "report":
        return cmd_report(args.days)

    state = StateStore()

    if args.command == "pause":
        until = state.pause_for(args.minutes)
        print(f"memguard paused until {_fmt_ts(until)}")
        return 0

    if args.command == "resume":
        state.resume()
        print("memguard resumed")
        return 0

    cfg_path = args.config or default_config_path()
    if not cfg_path.exists():
        print(f"Config file not found: {cfg_path}", file=sys.stderr)
        print("Run scripts/install.sh or pass --config <path>.", file=sys.stderr)
        return 2
    cfg = load_config(cfg_path)

    if args.command == "status":
        return cmd_status(cfg, state)
    if args.command == "tick":
        return cmd_tick(cfg, state)
    if args.command == "dry-run":
        return cmd_dry_run(cfg, state, _parse_tier_arg(args.tier), args.ignore_idle)
    if args.command == "run":
        return cmd_run(cfg, state, _parse_tier_arg(args.tier), args.ignore_idle)

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
