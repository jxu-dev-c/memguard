"""Quit apps that macOS auto-started at login. Manually opened instances are left alone."""
from __future__ import annotations

import os
import re
import signal
import subprocess
from typing import Any, Dict, List, Optional

from .executor import _send_signal, _wait_for_exit
from .state import append_history
from .telemetry import ProcessInfo

# Started once per GUI login, so its age is the age of the login session
SESSION_MARKER = "UserEventAgent (Aqua)"


def login_age(procs: Dict[int, ProcessInfo], uid: int) -> Optional[int]:
    ages = [p.age_seconds for p in procs.values() if p.uid == uid and p.args.endswith(SESSION_MARKER)]
    return max(ages) if ages else None


def autostarted(target: Dict[str, Any], procs: Dict[int, ProcessInfo], uid: int, window: float) -> List[int]:
    """PIDs matching the target that started within `window` seconds of login."""
    login = login_age(procs, uid)
    pattern = str(target.get("match", ""))
    if login is None or not pattern:
        return []
    return sorted(
        pid for pid, p in procs.items()
        if p.uid == uid and re.search(pattern, p.args) and 0 <= login - p.age_seconds <= window
    )


def vpn_may_be_active(bundle_id: str) -> bool:
    """Anything but a clear 'Disconnected' for this app counts as active."""
    try:
        p = subprocess.run(
            ["/usr/sbin/scutil", "--nc", "list"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return True
    if p.returncode != 0:
        return True
    return any(bundle_id in line and "(Disconnected)" not in line for line in p.stdout.splitlines())


def tick(
    cfg: Dict[str, Any], procs: Dict[int, ProcessInfo], now: float,
    frontmost_pid: Optional[int] = None, dry_run: bool = False,
) -> List[str]:
    c = cfg.get("login_quit", {})
    if not c.get("enabled", False):
        return []
    uid = os.getuid()
    login = login_age(procs, uid)
    # Only act shortly after login; later the user may have adopted the app
    if login is None or login > float(c.get("act_within_seconds", 900)):
        return []
    msgs: List[str] = []
    for t in c.get("targets", []):
        name = str(t.get("name", "app"))
        pids = autostarted(t, procs, uid, float(c.get("startup_window_seconds", 120)))
        # Let the app finish launching first, and never close what the user is looking at
        if not pids or frontmost_pid in pids or min(procs[p].age_seconds for p in pids) < 30:
            continue
        if t.get("vpn_bundle_id") and vpn_may_be_active(str(t["vpn_bundle_id"])):
            continue
        if dry_run:
            msgs.append(f"login quit: would quit {name}")
            continue
        _send_signal(pids, signal.SIGTERM)
        ok = not _wait_for_exit(pids, timeout_sec=8.0)
        append_history({
            "timestamp": now, "tier": 3, "target_key": f"login_quit:{name}", "name": f"Login quit {name}",
            "method": "sigterm", "succeeded": ok, "reason": "auto-started at login",
            "estimated_mem_mb": round(sum(procs[p].effective_mem_mb for p in pids), 1),
        })
        msgs.append(f"login quit: {name} {'quit' if ok else 'did NOT quit'}")
    return msgs
