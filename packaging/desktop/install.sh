#!/usr/bin/env bash
# Install the SentinelEdgeAI Console launcher (app-menu entry + sentinel-console command).
#
#   bash install.sh              for you only (~/.local), e.g. a laptop that watches a Pi
#   sudo bash install.sh --system    for every user on this machine (/usr/local)
#   bash install.sh --uninstall      (add --system for a system-wide install)
#
# Needs Chromium (or Chrome), openssl and curl; zenity for dialogs when started from the menu.
# 'sentinelctl install' runs the --system variant on sensors that have a desktop.
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
mode=user action=install
for arg in "$@"; do
  case "$arg" in
    --system) mode=system ;;
    --uninstall) action=uninstall ;;
    -h|--help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 1 ;;
  esac
done

if [ "$mode" = system ]; then
  [ "$(id -u)" -eq 0 ] || { echo "--system needs root (sudo)" >&2; exit 1; }
  BIN="${SENTINEL_DESKTOP_PREFIX:-/usr/local}/bin"
  SHARE="${SENTINEL_DESKTOP_PREFIX:-/usr/local}/share"
else
  BIN="$HOME/.local/bin"
  SHARE="${XDG_DATA_HOME:-$HOME/.local/share}"
fi
APPS="$SHARE/applications" ICONS="$SHARE/icons/hicolor/scalable/apps"

refresh() {
  command -v update-desktop-database >/dev/null && update-desktop-database -q "$APPS" 2>/dev/null || true
  command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -q -t "$SHARE/icons/hicolor" 2>/dev/null || true
}

if [ "$action" = uninstall ]; then
  rm -f "$BIN/sentinel-console" "$APPS/sentineledgeai-console.desktop" "$ICONS/sentineledgeai.svg"
  refresh
  echo "removed the SentinelEdgeAI Console launcher ($mode); saved settings stay in ~/.config/sentineledgeai-console"
  exit 0
fi

install -d "$BIN" "$APPS" "$ICONS"
install -m 755 "$SRC/sentinel-console" "$BIN/sentinel-console"
# absolute Exec path: ~/.local/bin is not on every desktop session's PATH
sed "s|^Exec=sentinel-console|Exec=$BIN/sentinel-console|" \
  "$SRC/sentineledgeai-console.desktop" > "$APPS/sentineledgeai-console.desktop"
chmod 644 "$APPS/sentineledgeai-console.desktop"
install -m 644 "$SRC/sentineledgeai.svg" "$ICONS/sentineledgeai.svg"
refresh

echo "installed: 'SentinelEdgeAI Console' in the app menu, and the command $BIN/sentinel-console"
for dep in openssl curl; do command -v "$dep" >/dev/null || echo "note: $dep is missing (sudo apt install $dep)"; done
command -v chromium >/dev/null || command -v chromium-browser >/dev/null || command -v google-chrome >/dev/null \
  || command -v google-chrome-stable >/dev/null || echo "note: install Chromium for the window (sudo apt install chromium)"
command -v zenity >/dev/null || echo "note: install zenity for dialogs when started from the menu (sudo apt install zenity)"
