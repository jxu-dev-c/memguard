---
name: memguard
description: >-
  Manage and optimize macOS memory usage via the memguard CLI and LaunchAgent
  (org.local.memguard). Use when the user asks to check Mac memory/swap
  pressure, diagnose memory hogs, clean up orphaned headless browsers or zombie
  processes, inspect reclaimed memory history, pause/resume background memory
  optimization, edit memguard whitelists or thresholds, or troubleshoot the
  memguard LaunchAgent.
---

# memguard

Manage the `memguard` macOS background memory manager (`org.local.memguard`) and its CLI.

## Core Commands

| Command | Purpose |
|---|---|
| `memguard status` | Live RAM, pressure level, compressor, swap, user state, LaunchAgent status, and top process groups with policy badges (`PROTECTED` / `managed`). |
| `memguard dry-run [--tier 1\|2\|3\|all] [--ignore-idle]` | Preview exact cleanup targets and estimated MB reclaimed without terminating any process. |
| `memguard run [--tier 1\|2\|3\|all] [--ignore-idle]` | Execute cleanup immediately and log results to `history.jsonl`. |
| `memguard report [--days N]` | Summarize reclaimed memory and recent actions over the last `N` days (default 7). |
| `memguard pause <minutes>` | Pause background LaunchAgent automation for `<minutes>`. |
| `memguard resume` | Resume paused automation immediately. |
| `memguard config` | Print resolved paths for `config.json`, `state.json`, logs, and `history.jsonl`. |

## Standard Workflows

### 1. Diagnose High Memory / Swap Pressure
1. Run `memguard status` to inspect pressure (`NORMAL` / `WARNING` / `CRITICAL`), `Swap`, `Compressor`, and top process groups.
2. Run `memguard dry-run` to see what `memguard` can immediately reclaim safely.
3. If the user wants to know what would happen while idle/locked, run `memguard dry-run --ignore-idle` (read-only).

### 2. Safe On-Demand Cleanup
1. Always run `memguard dry-run --tier <tier>` first and review the target list.
2. **Tier 1** (`memguard run --tier 1`) is safe to run while the user is active: it only targets detached `ppid=1` headless browser orphans (with no active loopback CDP client), orphaned `chrome_crashpad_handler`, and abandoned no-TTY CLI jobs.
3. **Tier 2 / Tier 3** (`--ignore-idle`): Do **not** run with `--ignore-idle` while the user is active unless the user explicitly approves closing/restarting the listed targets from `dry-run`.
4. After running, verify with `memguard status` and `memguard report --days 1`.

### 3. Edit Whitelists, Thresholds, or Rules
1. Locate the active config file with `memguard config` (default: `~/Library/Application Support/memguard/config.json`).
2. Read the current `config.json` and consult [config-schema.md](./references/config-schema.md) for field semantics.
3. Apply the requested edits (e.g., adding a bundle ID/pattern to `tier0_protected`, adjusting `min_idle_hours` / `max_mem_mb`, toggling `notifications.enabled` or `dry_run`).
4. Validate JSON syntax and verify policy effect without restarting the LaunchAgent (config is read fresh on every 60s tick):
   ```bash
   /usr/bin/python3 -m json.tool "$HOME/Library/Application Support/memguard/config.json" >/dev/null && memguard status && memguard dry-run
   ```

### 4. Inspect or Repair the LaunchAgent
1. Check LaunchAgent registration and exit status:
   ```bash
   launchctl print "gui/$(id -u)/org.local.memguard" | grep -E "state =|runs =|last exit code|path ="
   ```
2. Check logs (error log should be empty):
   ```bash
   tail -n 30 "$HOME/Library/Logs/memguard/launchd.log" "$HOME/Library/Logs/memguard/launchd.error.log"
   ```
3. Reload if needed:
   ```bash
   launchctl bootout "gui/$(id -u)/org.local.memguard" 2>/dev/null || true
   launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/org.local.memguard.plist"
   ```

### 5. Pause During Sensitive Workloads
When the user is running benchmarks, demos, or long unmonitored jobs and wants zero background interference:
```bash
memguard pause 120
```
Restore afterward with `memguard resume`.

## Safety Rules

- Never remove items from `tier0_protected` unless the user explicitly asks to unprotect that specific app or service.
- Never run `memguard run --tier 3 --ignore-idle` without showing `memguard dry-run --tier 3 --ignore-idle` and getting confirmation first.
- Never edit `config.json` without validating JSON syntax afterward; invalid JSON will cause background ticks to fail until fixed.
- If `memguard` is not found in `PATH`, invoke `/usr/bin/python3 "$HOME/Library/Application Support/memguard/memguard/cli.py"` directly.
