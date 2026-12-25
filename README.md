# memguard

Zero-disruption, zero-dependency background memory manager for macOS (`launchd` LaunchAgent + CLI).

`memguard` is designed for long-uptime Apple Silicon Macs (especially 16 GB machines) where memory pressure builds up over weeks from orphaned headless browsers, leaked auto-respawn agents, and long-idle background apps.

## Design Principles

- **~0 MB idle footprint**: Runs via `launchd` (`StartInterval=60s`, `Nice=15`, `LowPriorityIO=true`, `ProcessType=Background`) using built-in `/usr/bin/python3` stdlib only.
- **Zero disruption**: Tracks HID idle time (`ioreg`), screen lock (`CoreGraphics`), media/meeting display-sleep assertions (`pmset`), frontmost focus (`lsappinfo`), and per-process CPU deltas before touching anything.
- **Four-tier policy**:
  - **Tier 0 (Protected)**: Immutable whitelist for self-hosted services, VPN/network tools, terminals, editors, and active interactive subtrees.
  - **Tier 1 (Orphans & Zombies)**: Safe anytime cleanup of detached `ppid=1` headless browsers (`agent-browser`, `Google Chrome for Testing`, Playwright/Chromium with no active TCP/CDP clients), orphaned `chrome_crashpad_handler`, and abandoned no-TTY CLI jobs.
  - **Tier 2 (Leak-prone auto-respawn agents)**: Gentle `SIGTERM` only during `IDLE` or `LOCKED` when memory exceeds threshold (e.g., `SCIM_Extension`, `tipsd`, `logioptionsplus_agent`), letting `launchd` respawn a fresh low-memory instance. Targets can opt in to `SIGKILL` fallback (`force_kill`) and to running while the user is active (`any_state`), e.g. for a leaking `mediaanalysisd-access`.
  - **Tier 3 (Long-idle non-whitelisted GUI apps)**: Runs only during `IDLE`/`LOCKED` **and** under memory/swap pressure, gracefully closing non-whitelisted apps untouched for hours.

- **Docker idle stop (optional, off by default)**: Stops Docker Desktop after `idle_minutes` with no running containers and no `docker` CLI activity. Start it again with `docker desktop start`.
- **Login quit (optional, off by default)**: Quits listed apps that macOS auto-started at login, for apps that re-enable their own login item. Manually opened instances and connected VPNs are left alone.

## Quick Start

```bash
# Install runtime to ~/Library/Application Support/memguard, CLI to ~/.local/bin/memguard,
# agent skill to ~/.agents/skills/memguard, and load LaunchAgent
./scripts/install.sh
```

## Agent Skill

`skills/memguard/SKILL.md` is bundled in the repository and automatically installed to `~/.agents/skills/memguard/` by `./scripts/install.sh`, allowing coding agents (Antigravity, Claude Code, OpenCode, Codex, etc.) to diagnose memory pressure, preview/run safe cleanups, and adjust `config.json` on your behalf.

```bash
# Inspect live memory status and protection policy
memguard status

# Preview what would be reclaimed without touching any process
memguard dry-run

# Manually run Tier 1 orphan cleanup
memguard run --tier 1

# View reclaimed memory report
memguard report --days 7

# Pause / resume automation
memguard pause 60
memguard resume
```

## Configuration

Edit `~/Library/Application Support/memguard/config.json` (created from `config.example.json` on first install; preserved across upgrades).

Optional macOS Chrome native Memory Saver (discards inactive tabs cleanly without "Aw, Snap!" crash pages):

```bash
defaults write com.google.Chrome HighEfficiencyModeEnabled -bool true
```

## Testing

```bash
/usr/bin/python3 -m unittest discover -s tests -v
```

## Uninstall

```bash
./scripts/uninstall.sh          # keeps config/logs
./scripts/uninstall.sh --purge  # removes everything
```

## License

MIT
