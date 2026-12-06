#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

APP_DIR="${HOME}/Library/Application Support/memguard"
LOG_DIR="${HOME}/Library/Logs/memguard"
BIN_DIR="${HOME}/.local/bin"
SKILL_DIR="${HOME}/.agents/skills/memguard"
PLIST_DIR="${HOME}/Library/LaunchAgents"
PLIST_PATH="${PLIST_DIR}/org.local.memguard.plist"
LABEL="org.local.memguard"
UID_NUM="$(id -u)"

NO_LOAD=0
for arg in "$@"; do
  case "${arg}" in
    --no-load) NO_LOAD=1 ;;
    *)
      echo "Unknown option: ${arg}" >&2
      exit 1
      ;;
  esac
done

mkdir -p "${APP_DIR}" "${LOG_DIR}" "${BIN_DIR}" "${PLIST_DIR}" "${HOME}/.agents/skills"

# Sync Python package onto internal SSD so external-disk sleep/unmount never breaks launchd
rm -rf "${APP_DIR}/memguard"
cp -R "${REPO_ROOT}/memguard" "${APP_DIR}/memguard"
chmod +x "${APP_DIR}/memguard/cli.py"

# Install agent skill to ~/.agents/skills/memguard
if [[ -d "${REPO_ROOT}/skills/memguard" ]]; then
  rm -rf "${SKILL_DIR}"
  cp -R "${REPO_ROOT}/skills/memguard" "${SKILL_DIR}"
fi

# Install default config only if user does not already have one
if [[ ! -f "${APP_DIR}/config.json" ]]; then
  cp "${REPO_ROOT}/config.example.json" "${APP_DIR}/config.json"
  echo "Created default config at: ${APP_DIR}/config.json"
else
  echo "Preserved existing config: ${APP_DIR}/config.json"
fi

# Install CLI wrapper in ~/.local/bin/memguard
cat > "${BIN_DIR}/memguard" <<'EOF'
#!/usr/bin/env bash
exec /usr/bin/python3 "${HOME}/Library/Application Support/memguard/memguard/cli.py" "$@"
EOF
chmod +x "${BIN_DIR}/memguard"

# Render LaunchAgent plist with current user's $HOME
sed "s|__HOME__|${HOME}|g" "${REPO_ROOT}/launchd/org.local.memguard.plist.template" > "${PLIST_PATH}"
chmod 644 "${PLIST_PATH}"
plutil -lint "${PLIST_PATH}" >/dev/null

if [[ "${NO_LOAD}" -eq 0 ]]; then
  launchctl bootout "gui/${UID_NUM}/${LABEL}" 2>/dev/null || true
  launchctl bootstrap "gui/${UID_NUM}" "${PLIST_PATH}"
  echo "Loaded LaunchAgent: ${LABEL}"
else
  echo "Skipped launchctl bootstrap (--no-load)."
fi

echo "Installed memguard successfully."
echo "  Runtime : ${APP_DIR}"
echo "  CLI     : ${BIN_DIR}/memguard"
echo "  Skill   : ${SKILL_DIR}"
echo "  Plist   : ${PLIST_PATH}"
echo "  Logs    : ${LOG_DIR}"
