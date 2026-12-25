from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Set

from .state import StateStore
from .telemetry import (
    GuiAppInfo,
    MemorySnapshot,
    ProcessInfo,
    UserActivity,
    build_children_map,
    collect_subtree_pids,
    get_ancestor_pids,
    has_active_tcp_clients,
)


@dataclass
class ActionPlan:
    tier: int  # 1, 2, or 3
    target_key: str
    name: str
    pids: List[int]
    estimated_mem_mb: float
    estimated_cmprs_mb: float
    method: str  # "sigterm_kill_tree", "sigterm", "applescript_quit"
    reason: str
    bundle_id: Optional[str] = None
    cooldown_seconds: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)


class MemoryDetector:
    """Four-tier safety-first detector for macOS memory optimization."""

    def __init__(
        self,
        config: Dict[str, Any],
        current_uid: Optional[int] = None,
        self_pid: Optional[int] = None,
        tcp_check_fn: Callable[[Sequence[int]], bool] = has_active_tcp_clients,
    ) -> None:
        self.config = config
        self.current_uid = current_uid if current_uid is not None else os.getuid()
        self.self_pid = self_pid if self_pid is not None else os.getpid()
        self.tcp_check_fn = tcp_check_fn

    def _protected_bundle_ids(self) -> Set[str]:
        return set(self.config.get("tier0_protected", {}).get("bundle_ids", []))

    def _protected_patterns(self) -> List[str]:
        return list(self.config.get("tier0_protected", {}).get("process_patterns", []))

    def _interactive_parent_patterns(self) -> List[str]:
        return list(
            self.config.get("tier0_protected", {}).get(
                "interactive_session_patterns",
                [
                    "Terminal.app",
                    "iTerm2",
                    "iTerm.app",
                    "Visual Studio Code.app",
                    "/agy",
                    "/sshd",
                    "/tmux",
                    "/screen",
                ],
            )
        )

    def _matches_any(self, text: str, patterns: Sequence[str]) -> bool:
        low = text.lower()
        for pat in patterns:
            if pat.lower() in low:
                return True
        return False

    def is_protected_process(
        self,
        pid: int,
        procs: Dict[int, ProcessInfo],
        gui_by_pid: Dict[int, GuiAppInfo],
        activity: UserActivity,
        self_lineage: Set[int],
    ) -> bool:
        if pid <= 1 or pid in self_lineage:
            return True
        info = procs.get(pid)
        if not info:
            return True
        if info.uid != self.current_uid:
            return True
        if activity.frontmost_pid is not None and pid == activity.frontmost_pid:
            return True

        prot_bundles = self._protected_bundle_ids()
        prot_patterns = self._protected_patterns()

        gui = gui_by_pid.get(pid)
        if gui and (gui.bundle_id in prot_bundles or gui.bundle_id == activity.frontmost_bundle_id):
            return True

        if self._matches_any(info.args, prot_patterns):
            return True

        # Check full ancestor chain so child processes of protected services are never touched
        for anc in get_ancestor_pids(pid, procs):
            if anc in self_lineage or anc == activity.frontmost_pid:
                return True
            anc_gui = gui_by_pid.get(anc)
            if anc_gui and (
                anc_gui.bundle_id in prot_bundles
                or anc_gui.bundle_id == activity.frontmost_bundle_id
            ):
                return True
            anc_info = procs.get(anc)
            if anc_info and self._matches_any(anc_info.args, prot_patterns):
                return True

        return False

    def _has_live_terminal_or_session(
        self,
        pid: int,
        procs: Dict[int, ProcessInfo],
    ) -> bool:
        info = procs.get(pid)
        if not info:
            return True
        if info.tty not in ("??", "-", ""):
            return True
        sess_patterns = self._interactive_parent_patterns()
        for anc in get_ancestor_pids(pid, procs):
            anc_info = procs.get(anc)
            if not anc_info:
                continue
            if anc_info.tty not in ("??", "-", ""):
                return True
            if self._matches_any(anc_info.args, sess_patterns):
                return True
        return False

    def detect(
        self,
        now: float,
        mem: MemorySnapshot,
        activity: UserActivity,
        procs: Dict[int, ProcessInfo],
        gui_apps: List[GuiAppInfo],
        state: StateStore,
        allowed_tiers: Optional[Set[int]] = None,
        ignore_idle: bool = False,
        immediate_ancient: bool = False,
    ) -> List[ActionPlan]:
        tiers = allowed_tiers if allowed_tiers is not None else {1, 2, 3}
        actions: List[ActionPlan] = []
        claimed_pids: Set[int] = set()

        children_map = build_children_map(procs)
        gui_by_pid: Dict[int, GuiAppInfo] = {g.pid: g for g in gui_apps}
        self_lineage: Set[int] = {self.self_pid} | set(get_ancestor_pids(self.self_pid, procs))

        idle_cfg = self.config.get("idle_policy", {})
        respect_media = bool(idle_cfg.get("respect_media_assertions", True))
        tier2_idle_sec = int(idle_cfg.get("tier2_idle_seconds", 300))
        tier3_idle_sec = int(idle_cfg.get("tier3_idle_seconds", 900))

        user_state_t2 = "LOCKED" if ignore_idle else activity.state(tier2_idle_sec, respect_media)
        user_state_t3 = "LOCKED" if ignore_idle else activity.state(tier3_idle_sec, respect_media)

        # ---- TIER 1: Orphan & Zombie Processes (runs in all user states, zero disruption) ----
        if 1 in tiers and self.config.get("tier1_orphans", {}).get("enabled", True):
            t1_actions = self._detect_tier1(
                procs=procs,
                children_map=children_map,
                gui_by_pid=gui_by_pid,
                activity=activity,
                state=state,
                self_lineage=self_lineage,
                immediate_ancient=immediate_ancient,
            )
            for act in t1_actions:
                actions.append(act)
                claimed_pids.update(act.pids)

        # ---- TIER 2: Auto-Respawn Leak-Prone Background Agents (IDLE or LOCKED only) ----
        if (
            2 in tiers
            and self.config.get("tier2_respawn_agents", {}).get("enabled", True)
        ):
            t2_actions = self._detect_tier2(
                now=now,
                procs=procs,
                gui_by_pid=gui_by_pid,
                activity=activity,
                state=state,
                self_lineage=self_lineage,
                claimed_pids=claimed_pids,
                user_state=user_state_t2,
            )
            for act in t2_actions:
                actions.append(act)
                claimed_pids.update(act.pids)

        # ---- TIER 3: Long-Idle Non-Whitelisted GUI Apps (+ optional runaway renderer) ----
        pressure_cfg = self.config.get("pressure_thresholds", {})
        warning_swap_mb = float(pressure_cfg.get("warning_swap_mb", 3500))
        under_pressure = mem.pressure_level >= 2 or mem.swap_used_mb >= warning_swap_mb

        if (
            3 in tiers
            and self.config.get("tier3_idle_gui_apps", {}).get("enabled", True)
            and user_state_t3 in ("IDLE", "LOCKED")
            and (under_pressure or ignore_idle)
        ):
            t3_actions = self._detect_tier3(
                now=now,
                mem=mem,
                procs=procs,
                children_map=children_map,
                gui_apps=gui_apps,
                gui_by_pid=gui_by_pid,
                activity=activity,
                state=state,
                self_lineage=self_lineage,
                claimed_pids=claimed_pids,
                user_state=user_state_t3,
                ignore_idle=ignore_idle,
            )
            for act in t3_actions:
                actions.append(act)
                claimed_pids.update(act.pids)

        return actions

    def _detect_tier1(
        self,
        procs: Dict[int, ProcessInfo],
        children_map: Dict[int, List[int]],
        gui_by_pid: Dict[int, GuiAppInfo],
        activity: UserActivity,
        state: StateStore,
        self_lineage: Set[int],
        immediate_ancient: bool = False,
    ) -> List[ActionPlan]:
        cfg = self.config.get("tier1_orphans", {})
        min_age = int(cfg.get("min_age_seconds", 1800))
        min_zero_ticks = int(cfg.get("min_zero_cpu_ticks", 3))
        ancient_age = int(cfg.get("ancient_age_seconds", 86400))
        check_cdp = bool(cfg.get("check_active_cdp_sockets", True))
        headless_pats: List[str] = list(cfg.get("headless_browser_patterns", []))
        detached_cli_pats: List[str] = list(cfg.get("detached_cli_patterns", []))
        detached_min_age = int(cfg.get("detached_cli_min_age_seconds", 7200))

        actions: List[ActionPlan] = []
        claimed: Set[int] = set()

        def _is_stalled(pids: Sequence[int], age_sec: int) -> bool:
            if immediate_ancient and age_sec >= ancient_age:
                return True
            if age_sec >= ancient_age and state.data.get("last_tick_ts", 0.0) == 0.0:
                # First-ever observation for clearly ancient (>= 24h) detached orphans
                return True
            # Require every process in the subtree to be idle for min_zero_ticks
            return all(state.get_zero_cpu_ticks(p) >= min_zero_ticks for p in pids)

        # 1A. Orphan headless browser trees (agent-browser, Google Chrome for Testing, playwright)
        candidate_roots: List[int] = []
        for pid, info in procs.items():
            if info.uid != self.current_uid:
                continue
            if "chrome_crashpad_handler" in info.args:
                continue
            if not self._matches_any(info.args, headless_pats):
                continue
            if self.is_protected_process(pid, procs, gui_by_pid, activity, self_lineage):
                continue
            if self._has_live_terminal_or_session(pid, procs):
                continue
            # Only consider roots whose parent is init (1) or not itself a headless candidate
            parent = procs.get(info.ppid)
            if info.ppid == 1 or parent is None or not self._matches_any(parent.args, headless_pats):
                candidate_roots.append(pid)

        for root_pid in sorted(candidate_roots):
            if root_pid in claimed:
                continue
            root_info = procs[root_pid]
            if root_info.ppid != 1:
                # If it still has a living non-init parent, it is not orphaned
                continue
            if root_info.age_seconds < min_age:
                continue
            tree_pids = [
                p
                for p in collect_subtree_pids(root_pid, children_map)
                if p in procs and procs[p].uid == self.current_uid
            ]
            if not tree_pids:
                continue
            if any(
                self.is_protected_process(p, procs, gui_by_pid, activity, self_lineage)
                for p in tree_pids
            ):
                continue
            if not _is_stalled(tree_pids, root_info.age_seconds):
                continue
            if check_cdp and self.tcp_check_fn(tree_pids):
                continue

            total_mem = sum(procs[p].effective_mem_mb for p in tree_pids)
            total_cmprs = sum(procs[p].cmprs_mb for p in tree_pids)
            short_name = os.path.basename(root_info.args.split()[0])
            age_hours = root_info.age_seconds / 3600.0
            actions.append(
                ActionPlan(
                    tier=1,
                    target_key=f"tier1:headless:{root_pid}",
                    name=f"Orphan {short_name} (tree:{len(tree_pids)})",
                    pids=tree_pids,
                    estimated_mem_mb=round(total_mem, 1),
                    estimated_cmprs_mb=round(total_cmprs, 1),
                    method="sigterm_kill_tree",
                    reason=(
                        f"Detached headless browser root pid={root_pid} (ppid=1, "
                        f"age={age_hours:.1f}h, no active CDP client)"
                    ),
                )
            )
            claimed.update(tree_pids)

        # 1B. Detached zombie CLI jobs (e.g., abandoned pnpm/node dev tasks with ppid=1 & no tty)
        cli_roots: List[int] = []
        for pid, info in procs.items():
            if pid in claimed or info.uid != self.current_uid:
                continue
            if info.ppid != 1:
                continue
            if not detached_cli_pats or not self._matches_any(info.args, detached_cli_pats):
                continue
            if self.is_protected_process(pid, procs, gui_by_pid, activity, self_lineage):
                continue
            if self._has_live_terminal_or_session(pid, procs):
                continue
            if info.age_seconds < detached_min_age:
                continue
            cli_roots.append(pid)

        for root_pid in sorted(cli_roots):
            if root_pid in claimed:
                continue
            root_info = procs[root_pid]
            tree_pids = [
                p
                for p in collect_subtree_pids(root_pid, children_map)
                if p in procs and procs[p].uid == self.current_uid
            ]
            if any(
                self.is_protected_process(p, procs, gui_by_pid, activity, self_lineage)
                for p in tree_pids
            ):
                continue
            if not _is_stalled(tree_pids, root_info.age_seconds):
                continue
            total_mem = sum(procs[p].effective_mem_mb for p in tree_pids)
            total_cmprs = sum(procs[p].cmprs_mb for p in tree_pids)
            age_hours = root_info.age_seconds / 3600.0
            actions.append(
                ActionPlan(
                    tier=1,
                    target_key=f"tier1:cli:{root_pid}",
                    name=f"Orphan CLI (pid={root_pid}, tree:{len(tree_pids)})",
                    pids=tree_pids,
                    estimated_mem_mb=round(total_mem, 1),
                    estimated_cmprs_mb=round(total_cmprs, 1),
                    method="sigterm_kill_tree",
                    reason=f"Detached CLI task (ppid=1, tty=??, age={age_hours:.1f}h)",
                )
            )
            claimed.update(tree_pids)

        # 1C. Orphan chrome_crashpad_handler whose owning .app has no living non-crashpad process
        if cfg.get("orphan_crashpad_enabled", True):
            live_app_bundles: Set[str] = set()
            for pid, info in procs.items():
                if pid in claimed:
                    continue
                if "chrome_crashpad_handler" in info.args:
                    continue
                bundle = info.app_bundle_path
                if bundle:
                    live_app_bundles.add(bundle)

            orphan_crashpads: List[int] = []
            for pid, info in procs.items():
                if pid in claimed or info.uid != self.current_uid:
                    continue
                if info.ppid != 1:
                    continue
                if "chrome_crashpad_handler" not in info.args:
                    continue
                if info.age_seconds < min_age:
                    continue
                bundle = info.app_bundle_path
                if not bundle:
                    continue
                if bundle not in live_app_bundles:
                    orphan_crashpads.append(pid)

            if orphan_crashpads:
                total_mem = sum(procs[p].effective_mem_mb for p in orphan_crashpads)
                total_cmprs = sum(procs[p].cmprs_mb for p in orphan_crashpads)
                actions.append(
                    ActionPlan(
                        tier=1,
                        target_key="tier1:crashpad",
                        name=f"Orphan crashpad_handler ({len(orphan_crashpads)})",
                        pids=sorted(orphan_crashpads),
                        estimated_mem_mb=round(total_mem, 1),
                        estimated_cmprs_mb=round(total_cmprs, 1),
                        method="sigterm_kill_tree",
                        reason="crashpad_handler with ppid=1 and owning app not running",
                    )
                )
                claimed.update(orphan_crashpads)

        return actions

    def _detect_tier2(
        self,
        now: float,
        procs: Dict[int, ProcessInfo],
        gui_by_pid: Dict[int, GuiAppInfo],
        activity: UserActivity,
        state: StateStore,
        self_lineage: Set[int],
        claimed_pids: Set[int],
        user_state: str,
    ) -> List[ActionPlan]:
        cfg = self.config.get("tier2_respawn_agents", {})
        default_cooldown = float(cfg.get("cooldown_seconds", 21600))
        targets: List[Dict[str, Any]] = list(cfg.get("targets", []))
        actions: List[ActionPlan] = []

        for target in targets:
            name = str(target.get("name", "agent"))
            pattern = str(target.get("match", ""))
            max_mem_mb = float(target.get("max_mem_mb", 200))
            require_locked = bool(target.get("require_locked", False))
            cooldown = float(target.get("cooldown_seconds", default_cooldown))
            key = f"tier2:{name}"

            if not pattern:
                continue
            if require_locked and user_state != "LOCKED":
                continue
            # "any_state" targets are enforced even while the user is active
            if user_state not in ("IDLE", "LOCKED") and not target.get("any_state", False):
                continue
            if state.in_cooldown(key, cooldown, now):
                continue

            matched_pids: List[int] = []
            for pid, info in procs.items():
                if pid in claimed_pids or info.uid != self.current_uid:
                    continue
                if self.is_protected_process(pid, procs, gui_by_pid, activity, self_lineage):
                    continue
                exe = info.args.split()[0]
                if re.search(pattern, exe) or re.search(pattern, info.args):
                    matched_pids.append(pid)

            if not matched_pids:
                continue

            total_mem = sum(procs[p].effective_mem_mb for p in matched_pids)
            total_cmprs = sum(procs[p].cmprs_mb for p in matched_pids)
            if total_mem < max_mem_mb:
                continue

            actions.append(
                ActionPlan(
                    tier=2,
                    target_key=key,
                    name=f"Auto-respawn {name}",
                    pids=sorted(matched_pids),
                    estimated_mem_mb=round(total_mem, 1),
                    estimated_cmprs_mb=round(total_cmprs, 1),
                    method="sigterm_kill_tree" if target.get("force_kill", False) else "sigterm",
                    reason=(
                        f"Memory {total_mem:.1f}MB >= {max_mem_mb:.0f}MB "
                        f"during {user_state}; launchd respawns cleanly"
                    ),
                    cooldown_seconds=cooldown,
                )
            )

        return actions

    def _detect_tier3(
        self,
        now: float,
        mem: MemorySnapshot,
        procs: Dict[int, ProcessInfo],
        children_map: Dict[int, List[int]],
        gui_apps: List[GuiAppInfo],
        gui_by_pid: Dict[int, GuiAppInfo],
        activity: UserActivity,
        state: StateStore,
        self_lineage: Set[int],
        claimed_pids: Set[int],
        user_state: str,
        ignore_idle: bool = False,
    ) -> List[ActionPlan]:
        cfg = self.config.get("tier3_idle_gui_apps", {})
        default_cooldown = float(cfg.get("cooldown_seconds", 14400))
        targets: List[Dict[str, Any]] = list(cfg.get("targets", []))
        actions: List[ActionPlan] = []

        gui_by_bundle: Dict[str, List[GuiAppInfo]] = {}
        for app in gui_apps:
            gui_by_bundle.setdefault(app.bundle_id, []).append(app)

        for target in targets:
            bid = str(target.get("bundle_id", ""))
            name = str(target.get("name", bid))
            min_idle_hours = float(target.get("min_idle_hours", 24))
            min_mem_mb = float(target.get("min_mem_mb", 120))
            method = str(target.get("method", "sigterm"))
            cooldown = float(target.get("cooldown_seconds", default_cooldown))
            key = f"tier3:{bid}"

            if not bid or bid not in gui_by_bundle:
                continue
            if bid in self._protected_bundle_ids() or bid == activity.frontmost_bundle_id:
                continue
            if state.in_cooldown(key, cooldown, now):
                continue

            idle_sec = state.get_app_idle_seconds(bid, now)
            if not ignore_idle and idle_sec < (min_idle_hours * 3600.0):
                continue

            # Collect full app process tree
            root_pids = [a.pid for a in gui_by_bundle[bid] if a.pid in procs]
            tree_pids_set: Set[int] = set()
            for rpid in root_pids:
                for p in collect_subtree_pids(rpid, children_map):
                    if p in procs and procs[p].uid == self.current_uid and p not in claimed_pids:
                        tree_pids_set.add(p)

            if not tree_pids_set:
                continue
            if any(
                self.is_protected_process(p, procs, gui_by_pid, activity, self_lineage)
                for p in tree_pids_set
            ):
                continue

            total_mem = sum(procs[p].effective_mem_mb for p in tree_pids_set)
            total_cmprs = sum(procs[p].cmprs_mb for p in tree_pids_set)
            if total_mem < min_mem_mb:
                continue

            actions.append(
                ActionPlan(
                    tier=3,
                    target_key=key,
                    name=f"Idle GUI app {name}",
                    pids=sorted(root_pids),
                    estimated_mem_mb=round(total_mem, 1),
                    estimated_cmprs_mb=round(total_cmprs, 1),
                    method=method,
                    bundle_id=bid,
                    reason=(
                        f"Idle {idle_sec/3600.0:.1f}h >= {min_idle_hours:.0f}h, "
                        f"mem={total_mem:.1f}MB, pressure={mem.pressure_label}"
                    ),
                    cooldown_seconds=cooldown,
                    metadata={"subtree_count": len(tree_pids_set)},
                )
            )

        # Optional extreme-pressure Chrome runaway renderer reaper (disabled by default)
        chrome_cfg = cfg.get("chrome_runaway_renderer", {})
        if chrome_cfg.get("enabled", False):
            req_crit = bool(chrome_cfg.get("require_critical_pressure", True))
            req_locked = bool(chrome_cfg.get("require_locked", True))
            min_mem_mb = float(chrome_cfg.get("min_mem_mb", 1536))
            min_zero_ticks = int(chrome_cfg.get("min_zero_cpu_ticks", 10))
            crit_swap = float(self.config.get("pressure_thresholds", {}).get("critical_swap_mb", 6000))
            is_critical = mem.pressure_level >= 4 or mem.swap_used_mb >= crit_swap

            if (not req_crit or is_critical) and (not req_locked or user_state == "LOCKED"):
                for pid, info in procs.items():
                    if pid in claimed_pids or info.uid != self.current_uid:
                        continue
                    if "Google Chrome Helper (Renderer)" not in info.args and "Google Chrome Helper (Aperitif Renderer)" not in info.args:
                        continue
                    if info.effective_mem_mb < min_mem_mb:
                        continue
                    if state.get_zero_cpu_ticks(pid) < min_zero_ticks:
                        continue
                    key = f"tier3:chrome_renderer:{pid}"
                    if state.in_cooldown(key, default_cooldown, now):
                        continue
                    actions.append(
                        ActionPlan(
                            tier=3,
                            target_key=key,
                            name=f"Runaway Chrome Renderer (pid={pid})",
                            pids=[pid],
                            estimated_mem_mb=round(info.effective_mem_mb, 1),
                            estimated_cmprs_mb=round(info.cmprs_mb, 1),
                            method="sigterm",
                            reason=(
                                f"Single renderer {info.effective_mem_mb:.1f}MB >= {min_mem_mb:.0f}MB "
                                f"under CRITICAL pressure while LOCKED"
                            ),
                            cooldown_seconds=default_cooldown,
                        )
                    )

        return actions
