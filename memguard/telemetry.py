from __future__ import annotations

import json
import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple


def _run_cmd(cmd: Sequence[str], timeout: float = 10.0) -> Tuple[int, str]:
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout
    except (OSError, subprocess.SubprocessError):
        return -1, ""


def parse_size_mb(value: str) -> float:
    """Parse macOS top size string like '1695M', '245M+', '1.5G', '512K', '0B' into MB."""
    s = value.strip().rstrip("+-")
    if not s:
        return 0.0
    m = re.match(r"^([0-9]+(?:\.[0-9]+)?)\s*([BKMGTP]?)$", s, re.IGNORECASE)
    if not m:
        return 0.0
    num = float(m.group(1))
    unit = m.group(2).upper()
    if unit == "T":
        return num * 1024.0 * 1024.0
    if unit == "G":
        return num * 1024.0
    if unit == "M":
        return num
    if unit == "K":
        return num / 1024.0
    if unit == "B" or unit == "":
        return num / (1024.0 * 1024.0)
    return 0.0


def parse_etime_seconds(etime: str) -> int:
    """Parse ps etime format [[DD-]HH:]MM:SS into total seconds."""
    s = etime.strip()
    if not s:
        return 0
    days = 0
    if "-" in s:
        d_part, s = s.split("-", 1)
        try:
            days = int(d_part)
        except ValueError:
            days = 0
    parts = s.split(":")
    try:
        nums = [int(p) for p in parts]
    except ValueError:
        return 0
    if len(nums) == 3:
        hours, mins, secs = nums
    elif len(nums) == 2:
        hours, mins, secs = 0, nums[0], nums[1]
    elif len(nums) == 1:
        hours, mins, secs = 0, 0, nums[0]
    else:
        return 0
    return days * 86400 + hours * 3600 + mins * 60 + secs


def parse_cputime_seconds(cputime: str) -> float:
    """Parse ps cputime format (e.g. '1:23.45', '123:45.67', '1-02:03:04') into seconds."""
    s = cputime.strip()
    if not s:
        return 0.0
    days = 0
    if "-" in s:
        d_part, s = s.split("-", 1)
        try:
            days = int(d_part)
        except ValueError:
            days = 0
    parts = s.split(":")
    try:
        if len(parts) == 3:
            return days * 86400.0 + int(parts[0]) * 3600.0 + int(parts[1]) * 60.0 + float(parts[2])
        if len(parts) == 2:
            return days * 86400.0 + int(parts[0]) * 60.0 + float(parts[1])
        if len(parts) == 1:
            return float(parts[0])
    except ValueError:
        return 0.0
    return 0.0


@dataclass
class MemorySnapshot:
    timestamp: float
    total_ram_mb: float
    pressure_level: int  # 1=Normal, 2=Warning, 4=Critical
    free_mb: float
    active_mb: float
    inactive_mb: float
    wired_mb: float
    compressor_mb: float
    stored_compressed_mb: float
    swap_total_mb: float
    swap_used_mb: float
    swap_free_mb: float

    @property
    def pressure_label(self) -> str:
        if self.pressure_level >= 4:
            return "CRITICAL"
        if self.pressure_level >= 2:
            return "WARNING"
        return "NORMAL"


@dataclass
class UserActivity:
    hid_idle_seconds: float
    screen_locked: bool
    media_or_meeting_active: bool
    frontmost_bundle_id: Optional[str]
    frontmost_name: Optional[str]
    frontmost_pid: Optional[int]
    active_assertions: List[str] = field(default_factory=list)

    def state(self, idle_threshold_sec: int, respect_media: bool = True) -> str:
        if self.screen_locked:
            return "LOCKED"
        if respect_media and self.media_or_meeting_active:
            return "MEDIA_OR_MEETING"
        if self.hid_idle_seconds >= idle_threshold_sec:
            return "IDLE"
        return "ACTIVE"


@dataclass
class ProcessInfo:
    pid: int
    ppid: int
    pgid: int
    uid: int
    tty: str
    age_seconds: int
    cpu_seconds: float
    rss_mb: float
    mem_mb: float  # macOS footprint from top (fallback to rss_mb)
    cmprs_mb: float  # macOS compressed memory from top
    args: str

    @property
    def effective_mem_mb(self) -> float:
        return max(self.mem_mb, self.rss_mb)

    @property
    def app_bundle_path(self) -> Optional[str]:
        m = re.search(r"(/[^:]+\.app)/", self.args)
        return m.group(1) if m else None

    @property
    def app_bundle_name(self) -> Optional[str]:
        m = re.search(r"/([^/]+\.app)/", self.args)
        return m.group(1) if m else None


@dataclass
class GuiAppInfo:
    name: str
    bundle_id: str
    pid: int
    app_type: str  # Foreground, UIElement, BackgroundOnly


def get_memory_snapshot() -> MemorySnapshot:
    now = time.time()
    _, mem_str = _run_cmd(["sysctl", "-n", "hw.memsize"])
    total_ram_mb = (int(mem_str.strip()) / (1024.0 * 1024.0)) if mem_str.strip().isdigit() else 0.0

    _, pressure_str = _run_cmd(["sysctl", "-n", "kern.memorystatus_vm_pressure_level"])
    pressure_level = int(pressure_str.strip()) if pressure_str.strip().isdigit() else 1

    _, swap_str = _run_cmd(["sysctl", "-n", "vm.swapusage"])
    swap_total = swap_used = swap_free = 0.0
    m_tot = re.search(r"total\s*=\s*([0-9.]+[BKMG])", swap_str)
    m_used = re.search(r"used\s*=\s*([0-9.]+[BKMG])", swap_str)
    m_free = re.search(r"free\s*=\s*([0-9.]+[BKMG])", swap_str)
    if m_tot:
        swap_total = parse_size_mb(m_tot.group(1))
    if m_used:
        swap_used = parse_size_mb(m_used.group(1))
    if m_free:
        swap_free = parse_size_mb(m_free.group(1))

    _, vm_str = _run_cmd(["vm_stat"])
    page_size = 16384
    m_ps = re.search(r"page size of (\d+) bytes", vm_str)
    if m_ps:
        page_size = int(m_ps.group(1))

    def _pages(label: str) -> float:
        m = re.search(rf"^{re.escape(label)}:\s+(\d+)\.", vm_str, re.MULTILINE)
        if not m:
            return 0.0
        return (int(m.group(1)) * page_size) / (1024.0 * 1024.0)

    return MemorySnapshot(
        timestamp=now,
        total_ram_mb=total_ram_mb,
        pressure_level=pressure_level,
        free_mb=_pages("Pages free") + _pages("Pages speculative"),
        active_mb=_pages("Pages active"),
        inactive_mb=_pages("Pages inactive"),
        wired_mb=_pages("Pages wired down"),
        compressor_mb=_pages("Pages occupied by compressor"),
        stored_compressed_mb=_pages("Pages stored in compressor"),
        swap_total_mb=swap_total,
        swap_used_mb=swap_used,
        swap_free_mb=swap_free,
    )


def get_hid_idle_seconds() -> float:
    _, out = _run_cmd(["ioreg", "-c", "IOHIDSystem"])
    m = re.search(r'"HIDIdleTime"\s*=\s*(\d+)', out)
    if not m:
        return 0.0
    return int(m.group(1)) / 1_000_000_000.0


def is_screen_locked() -> bool:
    script = (
        'ObjC.import("CoreGraphics");'
        'const d = ObjC.deepUnwrap($.CGSessionCopyCurrentDictionary());'
        'JSON.stringify({locked: Boolean(d && d.CGSSessionScreenIsLocked)});'
    )
    rc, out = _run_cmd(["osascript", "-l", "JavaScript", "-e", script], timeout=5.0)
    if rc != 0 or not out.strip():
        return False
    try:
        data = json.loads(out.strip().splitlines()[-1])
        return bool(data.get("locked", False))
    except (ValueError, TypeError):
        return False


def get_media_or_meeting_assertions() -> Tuple[bool, List[str]]:
    _, out = _run_cmd(["pmset", "-g", "assertions"])
    if not out:
        return False, []
    reasons: List[str] = []
    # Check system-wide PreventUserIdleDisplaySleep == 1 (video playback, presentation, meeting)
    m_disp = re.search(r"^\s*PreventUserIdleDisplaySleep\s+(\d+)", out, re.MULTILINE)
    if m_disp and int(m_disp.group(1)) > 0:
        reasons.append("PreventUserIdleDisplaySleep")

    # Check active audio / video / conferencing process assertions
    media_keywords = (
        "coreaudiod",
        "NoDisplaySleepAssertion",
        "Playing audio",
        "Video",
        "Zoom",
        "FaceTime",
        "Meeting",
        "WebRTC",
        "IINA",
        "VLC",
    )
    for line in out.splitlines():
        if "Listed by owning process:" in line:
            continue
        if "pid " in line and any(k.lower() in line.lower() for k in media_keywords):
            # Ignore generic powerd display-on assertion
            if "Powerd - Prevent sleep while display is on" in line:
                continue
            reasons.append(line.strip()[:120])

    return (len(reasons) > 0), reasons


def get_frontmost_app() -> Tuple[Optional[str], Optional[str], Optional[int]]:
    rc, front_asn = _run_cmd(["lsappinfo", "front"])
    asn = front_asn.strip()
    if rc != 0 or not asn:
        return None, None, None
    rc2, info = _run_cmd(
        ["lsappinfo", "info", "-only", "bundleid", "-only", "name", "-only", "pid", asn]
    )
    if rc2 != 0:
        return None, None, None
    m_bid = re.search(r'"CFBundleIdentifier"="([^"]+)"', info)
    m_name = re.search(r'"LSDisplayName"="([^"]+)"', info)
    m_pid = re.search(r'"pid"=(\d+)', info)
    return (
        m_bid.group(1) if m_bid else None,
        m_name.group(1) if m_name else None,
        int(m_pid.group(1)) if m_pid else None,
    )


def get_user_activity() -> UserActivity:
    hid_idle = get_hid_idle_seconds()
    locked = is_screen_locked()
    media_active, assertions = get_media_or_meeting_assertions()
    bid, name, pid = get_frontmost_app()
    return UserActivity(
        hid_idle_seconds=hid_idle,
        screen_locked=locked,
        media_or_meeting_active=media_active,
        frontmost_bundle_id=bid,
        frontmost_name=name,
        frontmost_pid=pid,
        active_assertions=assertions,
    )


def _get_top_memory_map() -> Dict[int, Tuple[float, float]]:
    """Return pid -> (mem_mb, cmprs_mb) from a single macOS top snapshot."""
    rc, out = _run_cmd(["top", "-l", "1", "-stats", "pid,mem,cmprs"], timeout=12.0)
    result: Dict[int, Tuple[float, float]] = {}
    if rc != 0 or not out:
        return result
    in_table = False
    for line in out.splitlines():
        if line.startswith("PID"):
            in_table = True
            continue
        if not in_table or not line.strip():
            continue
        parts = line.split()
        if len(parts) < 3 or not parts[0].isdigit():
            continue
        pid = int(parts[0])
        result[pid] = (parse_size_mb(parts[1]), parse_size_mb(parts[2]))
    return result


def get_process_table(include_top: bool = True) -> Dict[int, ProcessInfo]:
    top_map = _get_top_memory_map() if include_top else {}
    rc, out = _run_cmd(["ps", "-axo", "pid,ppid,pgid,uid,tty,etime,cputime,rss,args"])
    procs: Dict[int, ProcessInfo] = {}
    if rc != 0 or not out:
        return procs
    for line in out.splitlines()[1:]:
        parts = line.strip().split(None, 8)
        if len(parts) < 9:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
            pgid = int(parts[2])
            uid = int(parts[3])
            tty = parts[4]
            age_sec = parse_etime_seconds(parts[5])
            cpu_sec = parse_cputime_seconds(parts[6])
            rss_mb = int(parts[7]) / 1024.0
            args = parts[8]
        except ValueError:
            continue
        mem_mb, cmprs_mb = top_map.get(pid, (rss_mb, 0.0))
        procs[pid] = ProcessInfo(
            pid=pid,
            ppid=ppid,
            pgid=pgid,
            uid=uid,
            tty=tty,
            age_seconds=age_sec,
            cpu_seconds=cpu_sec,
            rss_mb=rss_mb,
            mem_mb=mem_mb,
            cmprs_mb=cmprs_mb,
            args=args,
        )
    return procs


def get_running_gui_apps() -> List[GuiAppInfo]:
    rc, out = _run_cmd(["lsappinfo", "list"])
    if rc != 0 or not out:
        return []
    apps: List[GuiAppInfo] = []
    blocks = re.split(r"\n(?=\d+\)\s+)", out)
    for b in blocks:
        m_head = re.match(r'^\d+\)\s+"([^"]+)"', b)
        m_bid = re.search(r'bundleID="([^"]+)"', b)
        m_pid = re.search(r"pid\s*=\s*(\d+)", b)
        m_type = re.search(r'type="([^"]+)"', b)
        if m_head and m_bid and m_pid:
            apps.append(
                GuiAppInfo(
                    name=m_head.group(1),
                    bundle_id=m_bid.group(1),
                    pid=int(m_pid.group(1)),
                    app_type=m_type.group(1) if m_type else "Unknown",
                )
            )
    return apps


def has_active_tcp_clients(pids: Sequence[int]) -> bool:
    """Check whether any PID has an active loopback ESTABLISHED TCP socket (e.g. local CDP client)."""
    clean_pids = [str(p) for p in pids if p > 1]
    if not clean_pids:
        return False
    rc, out = _run_cmd(
        ["lsof", "-nP", "-a", "-p", ",".join(clean_pids), "-iTCP", "-sTCP:ESTABLISHED"],
        timeout=6.0,
    )
    if rc != 0 or not out.strip():
        return False
    for line in out.splitlines():
        if not line.strip() or line.startswith("COMMAND"):
            continue
        # Local CDP / WebDriver / Playwright clients connect over loopback.
        # Ignore background outbound internet sockets (e.g. Chrome GCM/MTalk port 5228).
        if "127.0.0.1:" in line or "[::1]:" in line or "localhost:" in line:
            return True
    return False


def build_children_map(procs: Dict[int, ProcessInfo]) -> Dict[int, List[int]]:
    children: Dict[int, List[int]] = {}
    for pid, info in procs.items():
        children.setdefault(info.ppid, []).append(pid)
    return children


def collect_subtree_pids(root_pid: int, children_map: Dict[int, List[int]]) -> List[int]:
    visited: Set[int] = set()
    order: List[int] = []
    stack = [root_pid]
    while stack:
        cur = stack.pop()
        if cur in visited:
            continue
        visited.add(cur)
        order.append(cur)
        for child in children_map.get(cur, []):
            stack.append(child)
    return order


def get_ancestor_pids(pid: int, procs: Dict[int, ProcessInfo]) -> List[int]:
    ancestors: List[int] = []
    seen: Set[int] = {pid}
    cur = procs.get(pid)
    while cur and cur.ppid > 1 and cur.ppid not in seen:
        ancestors.append(cur.ppid)
        seen.add(cur.ppid)
        cur = procs.get(cur.ppid)
    return ancestors
