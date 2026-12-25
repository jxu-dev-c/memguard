"""Stop Docker Desktop after a period with no containers and no docker CLI activity."""
from __future__ import annotations

import os
import subprocess
from typing import Any, Dict, List, Optional

from .state import StateStore, append_history

DOCKER = "/usr/local/bin/docker"
VM_PATTERN = r"com\.apple\.Virtualization\.VirtualMachine|com\.docker\.krun"


def _pgrep(*args: str) -> List[str]:
    p = subprocess.run(
        ["/usr/bin/pgrep", "-U", str(os.getuid()), *args],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=5, check=False,
    )
    return p.stdout.split()


def backend_pid() -> Optional[str]:
    pids = _pgrep("-o", "-f", r"com\.docker\.backend")
    return pids[0] if pids else None


def is_busy() -> bool:
    """Anything unknown counts as busy, so an error never stops Docker."""
    if _pgrep("-x", "docker|docker-compose|docker-buildx"):
        return True
    # No VM means the engine is asleep (no containers); querying would wake it.
    if not _pgrep("-f", VM_PATTERN):
        return False
    try:
        p = subprocess.run(
            [DOCKER, "--context", "desktop-linux", "ps", "-q"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=20, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return True
    return p.returncode != 0 or bool(p.stdout.strip())


def stop_docker() -> bool:
    try:
        return subprocess.run(
            [DOCKER, "desktop", "stop"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=90, check=False,
        ).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def tick(cfg: Dict[str, Any], state: StateStore, now: float, dry_run: bool = False) -> Optional[str]:
    """Run one check. Returns a log line when Docker was (or would be) stopped."""
    c = cfg.get("docker_idle", {})
    if not c.get("enabled", False):
        state.data.pop("docker_idle", None)
        return None
    idle_sec = float(c.get("idle_minutes", 30)) * 60
    every = float(c.get("check_interval_seconds", 300))
    prev = state.data.get("docker_idle") or {}
    if 0 <= now - float(prev.get("checked", 0)) < every - 5:
        return None

    pid = backend_pid()
    if pid is None:
        state.data.pop("docker_idle", None)
        return None
    cur = {"pid": pid, "since": now, "checked": now}
    state.data["docker_idle"] = cur
    if is_busy():
        return None
    # Keep the running count only for the same Docker session with no gap (Mac asleep)
    if prev.get("pid") == pid and now - float(prev.get("checked", 0)) <= every * 3:
        cur["since"] = float(prev.get("since", now))
    idle = now - cur["since"]
    if idle < idle_sec:
        return None
    if dry_run:
        return f"docker idle {idle / 60:.0f} min, would stop Docker Desktop"
    if is_busy():
        cur["since"] = now
        return None
    ok = stop_docker()
    cur["since"] = now  # a failed stop waits a full idle period before retrying
    append_history({
        "timestamp": now, "tier": 3, "target_key": "docker_idle", "name": "Docker Desktop idle stop",
        "method": "docker desktop stop", "succeeded": ok, "reason": f"no containers for {idle / 60:.0f} min",
    })
    return f"docker idle {idle / 60:.0f} min, stop {'succeeded' if ok else 'FAILED'}"
