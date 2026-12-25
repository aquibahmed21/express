#!/usr/bin/env bash
# Daily copy of the host phone's data (family, accounts and chats, expense) to this PC, over adb.
# Needs no password; the PC and the phone must be on the same Wi-Fi with adb-over-network on.
# The backups hold PIN hashes, private chats and service keys, so they are readable by you only.
#   PHONE=<ip:port>  BACKUP_DIR=<folder>  KEEP=<how many>   (all optional)
set -euo pipefail
umask 077
PHONE="${PHONE:-192.168.0.132:5555}"
BACKUP_DIR="${BACKUP_DIR:-$HOME/vps-backups}"
KEEP="${KEEP:-14}"
ADB="$(command -v adb || echo "$HOME/Android/Sdk/platform-tools/adb")"

mkdir -p "$BACKUP_DIR"
OUT="$BACKUP_DIR/vps-$(date +%Y%m%d-%H%M%S).tar.gz"
trap 'rm -f "$OUT.part"' EXIT
fail() {
  echo "backup failed: $1" >&2
  command -v notify-send >/dev/null && notify-send -u critical "Phone backup failed" "$1" || true
  exit 1
}

timeout 30 "$ADB" connect "$PHONE" >/dev/null 2>&1 || true
timeout 30 "$ADB" -s "$PHONE" get-state >/dev/null 2>&1 || fail "phone $PHONE not reachable"
timeout 900 "$ADB" -s "$PHONE" exec-out 'cd /sdcard/VpsHost && tar -cf - family voip expense 2>/dev/null' | gzip > "$OUT.part" || fail "copy stopped"
# adb does not pass on the phone's exit code, so look inside what arrived
tar -xzOf "$OUT.part" family/auth.json 2>/dev/null | python3 -I -c 'import json,sys; json.load(sys.stdin)' 2>/dev/null || fail "copy is incomplete"
tar -tzf "$OUT.part" >/dev/null || fail "copy is damaged"
mv "$OUT.part" "$OUT"
# shellcheck disable=SC2012
ls -1t "$BACKUP_DIR"/vps-*.tar.gz | tail -n +"$((KEEP + 1))" | xargs -r rm -f
echo "backup saved: $OUT ($(du -h "$OUT" | cut -f1))"
