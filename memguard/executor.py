from __future__ import annotations

import os
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from .detector import ActionPlan
from .state import StateStore, append_history
from .telemetry import MemorySnapshot, get_memory_snapshot


@dataclass
class ExecutionResult:
    action: ActionPlan
    executed: bool
    succeeded: bool
    terminated_pids: List[int]
    remaining_pids: List[int]
    error: Optional[str] = None


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _send_signal(pids: List[int], sig: int) -> List[int]:
    signalled: List[int] = []
    for pid in pids:
        if pid <= 1:
            continue
        try:
            os.kill(pid, sig)
            signalled.append(pid)
        except (ProcessLookupError, PermissionError, OSError):
            continue
    return signalled


def _wait_for_exit(pids: List[int], timeout_sec: float = 3.0) -> List[int]:
    deadline = time.time() + timeout_sec
    alive = [p for p in pids if _pid_alive(p)]
    while alive and time.time() < deadline:
        time.sleep(0.2)
        alive = [p for p in alive if _pid_alive(p)]
    return alive


def send_macos_notification(title: str, message: str) -> bool:
    safe_title = title.replace("\\", "\\\\").replace('"', '\\"')
    safe_msg = message.replace("\\", "\\\\").replace('"', '\\"')
    script = f'display notification "{safe_msg}" with title "{safe_title}"'
    try:
        proc = subprocess.run(
            ["osascript", "-e", script],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5.0,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class ActionExecutor:
    """Safely executes ActionPlans with dry-run support, history logging, and notifications."""

    def __init__(
        self,
        config: Dict[str, Any],
        state: StateStore,
        history_path: Optional[Path] = None,
    ) -> None:
        self.config = config
        self.state = state
        self.history_path = history_path

    def execute_one(self, action: ActionPlan, dry_run: bool = False) -> ExecutionResult:
        if dry_run:
            return ExecutionResult(
                action=action,
                executed=False,
                succeeded=True,
                terminated_pids=[],
                remaining_pids=list(action.pids),
            )

        err: Optional[str] = None
        if action.method == "applescript_quit" and action.bundle_id:
            try:
                subprocess.run(
                    ["osascript", "-e", f'tell application id "{action.bundle_id}" to quit'],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=8.0,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                err = str(exc)
            alive = _wait_for_exit(action.pids, timeout_sec=5.0)
        elif action.method == "sigterm_kill_tree":
            # Signal children first (reverse sorted order as heuristic), then root
            ordered = list(reversed(action.pids))
            _send_signal(ordered, signal.SIGTERM)
            alive = _wait_for_exit(ordered, timeout_sec=3.0)
            if alive:
                _send_signal(alive, signal.SIGKILL)
                alive = _wait_for_exit(alive, timeout_sec=1.5)
        else:
            # Gentle SIGTERM only (no SIGKILL) for auto-respawn agents & GUI apps
            _send_signal(action.pids, signal.SIGTERM)
            alive = _wait_for_exit(action.pids, timeout_sec=3.0)

        terminated = [p for p in action.pids if p not in alive]
        succeeded = len(terminated) > 0 and err is None
        # Tier 2 failures also cool down, so a stuck agent is not retried every tick
        if (succeeded or action.tier == 2) and action.cooldown_seconds > 0:
            self.state.mark_cooldown(action.target_key)

        return ExecutionResult(
            action=action,
            executed=True,
            succeeded=succeeded,
            terminated_pids=terminated,
            remaining_pids=alive,
            error=err,
        )

    def execute_batch(
        self,
        actions: List[ActionPlan],
        before_mem: MemorySnapshot,
        dry_run: bool = False,
        notify: bool = True,
    ) -> List[ExecutionResult]:
        results: List[ExecutionResult] = []
        if not actions:
            self._maybe_notify_critical(before_mem, dry_run=dry_run, notify=notify)
            return results

        for act in actions:
            res = self.execute_one(act, dry_run=dry_run)
            results.append(res)

        if dry_run:
            return results

        # Brief settle so macOS updates vm_stat / swap counters
        time.sleep(1.0)
        after_mem = get_memory_snapshot()

        reclaimed_est_mb = sum(
            r.action.estimated_mem_mb for r in results if r.succeeded
        )
        reclaimed_cmprs_mb = sum(
            r.action.estimated_cmprs_mb for r in results if r.succeeded
        )

        now = time.time()
        for r in results:
            append_history(
                {
                    "timestamp": now,
                    "tier": r.action.tier,
                    "target_key": r.action.target_key,
                    "name": r.action.name,
                    "method": r.action.method,
                    "succeeded": r.succeeded,
                    "terminated_count": len(r.terminated_pids),
                    "remaining_count": len(r.remaining_pids),
                    "estimated_mem_mb": r.action.estimated_mem_mb,
                    "estimated_cmprs_mb": r.action.estimated_cmprs_mb,
                    "reason": r.action.reason,
                    "swap_before_mb": round(before_mem.swap_used_mb, 1),
                    "swap_after_mb": round(after_mem.swap_used_mb, 1),
                    "compressor_before_mb": round(before_mem.compressor_mb, 1),
                    "compressor_after_mb": round(after_mem.compressor_mb, 1),
                    "pressure_before": before_mem.pressure_label,
                    "pressure_after": after_mem.pressure_label,
                },
                path=self.history_path,
            )

        notif_cfg = self.config.get("notifications", {})
        if notify and notif_cfg.get("enabled", True):
            min_notify_mb = float(
                self.config.get("pressure_thresholds", {}).get("notify_reclaimed_mb", 300)
            )
            reclaim_cd = float(notif_cfg.get("reclaim_cooldown_seconds", 3600))
            if reclaimed_est_mb >= min_notify_mb and self.state.can_notify("reclaim", reclaim_cd, now):
                summary_names = ", ".join(r.action.name for r in results if r.succeeded)[:90]
                send_macos_notification(
                    "memguard 已释放内存",
                    f"回收约 {reclaimed_est_mb:.0f} MB（压缩 {reclaimed_cmprs_mb:.0f} MB）：{summary_names}",
                )
                self.state.mark_notified("reclaim", now)

        self._maybe_notify_critical(after_mem, dry_run=dry_run, notify=notify)
        return results

    def _maybe_notify_critical(
        self, mem: MemorySnapshot, dry_run: bool, notify: bool
    ) -> None:
        if dry_run or not notify:
            return
        notif_cfg = self.config.get("notifications", {})
        if not notif_cfg.get("enabled", True):
            return
        crit_swap = float(
            self.config.get("pressure_thresholds", {}).get("critical_swap_mb", 6000)
        )
        if mem.pressure_level >= 4 or mem.swap_used_mb >= crit_swap:
            crit_cd = float(notif_cfg.get("critical_cooldown_seconds", 7200))
            now = time.time()
            if self.state.can_notify("critical", crit_cd, now):
                send_macos_notification(
                    "memguard 内存高压提醒",
                    f"当前压力 {mem.pressure_label}，Swap {mem.swap_used_mb:.0f} MB，压缩池 {mem.compressor_mb:.0f} MB。可运行 memguard status 查看。",
                )
                self.state.mark_notified("critical", now)
