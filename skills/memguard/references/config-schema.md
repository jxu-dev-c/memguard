# `memguard` Configuration Reference (`config.json`)

Default location: `~/Library/Application Support/memguard/config.json` (reloaded automatically on every LaunchAgent tick).

## Top-Level Sections

### `dry_run` (boolean)
When `true`, scheduled `tick` cycles evaluate all rules and log summaries without sending any signals.

### `pressure_thresholds`
| Key | Default | Meaning |
|---|---:|---|
| `warning_swap_mb` | `3500` | Swap threshold (MB) that enables Tier 3 evaluation even if kernel pressure is still `1`. |
| `critical_swap_mb` | `6000` | Swap threshold (MB) considered critical for notifications and optional runaway renderer reaping. |
| `notify_reclaimed_mb` | `300` | Minimum estimated MB reclaimed in one cycle to trigger a macOS notification. |

### `idle_policy`
| Key | Default | Meaning |
|---|---:|---|
| `tier2_idle_seconds` | `300` | Minimum HID idle seconds before Tier 2 auto-respawn agents may be recycled (unless screen is locked). |
| `tier3_idle_seconds` | `900` | Minimum HID idle seconds before Tier 3 idle GUI apps may be closed (unless screen is locked). |
| `respect_media_assertions` | `true` | Blocks `IDLE` state when `pmset -g assertions` shows active display-sleep prevention or audio/video/meeting activity. |

### `tier0_protected`
Processes matching any rule here—or any descendant of a matching process, or the frontmost app—are never terminated.
- `bundle_ids`: macOS bundle identifiers (find via `lsappinfo list`).
- `process_patterns`: Case-insensitive substrings matched against full command line (`ps args`).
- `interactive_session_patterns`: Ancestor patterns treated as live interactive terminal/IDE sessions to shield child CLI processes from Tier 1 cleanup.

### `tier1_orphans`
Runs in all user states (`ACTIVE`, `IDLE`, `LOCKED`) because targets are strictly detached orphans (`ppid == 1`, no controlling TTY).
- `min_age_seconds` (`1800`): Minimum age before a headless browser root is eligible.
- `ancient_age_seconds` (`86400`): Age above which first-run detection does not need to wait for `min_zero_cpu_ticks`.
- `min_zero_cpu_ticks` (`3`): Consecutive ticks with <= 0.15s CPU delta required across the process tree.
- `check_active_cdp_sockets` (`true`): Skips any browser tree holding an `ESTABLISHED` loopback TCP connection (`127.0.0.1` / `[::1]` / `localhost`).
- `headless_browser_patterns`: Patterns identifying headless browser roots.
- `detached_cli_patterns` & `detached_cli_min_age_seconds`: Detached `ppid=1` no-TTY CLI tasks eligible for cleanup.
- `orphan_crashpad_enabled` (`true`): Cleans `chrome_crashpad_handler` processes with `ppid=1` whose owning `.app` bundle has no living main process.

### `tier2_respawn_agents`
`SIGTERM` for `launchd`-managed agents that respawn cleanly with low memory. `SIGKILL` is used only for targets with `force_kill`. Failed attempts also start the cooldown.
Each item in `targets`:
- `name`: Unique label used for cooldown tracking (`tier2:<name>`).
- `match`: Regex matched against executable path or full `args`.
- `max_mem_mb`: Trigger threshold (MB, using macOS `top` footprint fallback to RSS).
- `require_locked`: If `true`, only runs when the screen is locked (recommended for input/peripheral daemons like `logioptionsplus_agent`).
- `any_state` (`false`): If `true`, also runs while the user is `ACTIVE`.
- `force_kill` (`false`): If `true`, sends `SIGKILL` when the process ignores `SIGTERM` for 3 seconds.
- `cooldown_seconds`: Overrides the section default for this target.

### `tier3_idle_gui_apps`
Runs only when user is `IDLE` (`>= tier3_idle_seconds`) or `LOCKED` **and** system is under memory/swap pressure.
Each item in `targets`:
- `bundle_id`, `name`: Target app identifiers.
- `min_idle_hours`: Hours since the app was last frontmost or had > 2s CPU activity per tick.
- `min_mem_mb`: Minimum aggregate process-tree memory (MB) before closing.
- `method`: `"sigterm"` (for stateless/cloud-synced apps) or `"applescript_quit"` (sends `kAEQuitApplication` so unsaved document prompts are respected).

`chrome_runaway_renderer` (disabled by default):
- Optional extreme-pressure-only reaper for single Chrome renderer processes exceeding `min_mem_mb` while `LOCKED` under `CRITICAL` pressure.

### `docker_idle`
Stops Docker Desktop (`docker desktop stop`) when it is unused. Errors count as "in use".
- `enabled` (`false`): Turn the policy on.
- `idle_minutes` (`30`): Continuous idle time before stopping. Resets on activity, a new Docker session, or a gap in checks (Mac asleep).
- `check_interval_seconds` (`300`): Time between checks.

### `login_quit`
Sends `SIGTERM` to listed apps that started at login. It ignores Tier 0 because each target is an explicit opt-in.
- `enabled` (`false`): Turn the rule on.
- `startup_window_seconds` (`120`): An instance started this soon after login counts as auto-started.
- `act_within_seconds` (`900`): Only act this long after login; later instances are left alone.
- `targets`: `name`, `match` (regex on full `args`), and optional `vpn_bundle_id` (skip unless that app's VPN is clearly disconnected).

### `notifications`
- `enabled` (`true`): Toggle macOS Notification Center alerts.
- `reclaim_cooldown_seconds` (`3600`): Minimum seconds between reclaim notifications.
- `critical_cooldown_seconds` (`7200`): Minimum seconds between sustained-critical reminders.
