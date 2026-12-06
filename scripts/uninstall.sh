#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${HOME}/Library/Application Support/memguard"
LOG_DIR="${HOME}/Library/Logs/memguard"
BIN_PATH="${HOME}/.local/bin/memguard"
SKILL_DIR="${HOME}/.agents/skills/memguard"
PLIST_PATH="${HOME}/Library/LaunchAgents/org.local.memguard.plist"
LABEL="org.local.memguard"
UID_NUM="$(id -u)"

PURGE_DATA=0
for arg in "$@"; do
  case "${arg}" in
    --purge) PURGE_DATA=1 ;;
    *)
      echo "Unknown option: ${arg}" >&2
      exit 1
      ;;
  esac
done

launchctl bootout "gui/${UID_NUM}/${LABEL}" 2>/dev/null || true
rm -f "${PLIST_PATH}" "${BIN_PATH}"
rm -rf "${APP_DIR}/memguard" "${APP_DIR}/memguard.lock" "${SKILL_DIR}"

if [[ "${PURGE_DATA}" -eq 1 ]]; then
  rm -rf "${APP_DIR}" "${LOG_DIR}"
  echo "Uninstalled memguard and purged config, state, and logs."
else
  echo "Uninstalled memguard LaunchAgent and CLI."
  echo "Config/state preserved in ${APP_DIR} (pass --purge to remove)."
fi
