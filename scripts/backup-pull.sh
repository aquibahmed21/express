#!/usr/bin/env bash
# Pulls a full backup of the MeshCall server (accounts, chat history, family, expense data; optionally uploaded
# files) to this PC. Run it nightly from cron, e.g.:  30 2 * * *  /path/to/backup-pull.sh
#
# Config file (default ~/.meshcall-backup.conf, chmod 600):
#   MESHCALL_PHONE=<root phone>
#   MESHCALL_PASSWORD=<root password>
#   BACKUP_DIR=$HOME/meshcall-backups       # optional
#   KEEP=14                                 # optional: how many backups to keep
#   WITH_FILES=0                            # 1 = also download all uploaded files/photos (can be large)
#   POINTER=https://aquibahmed21.github.io/server/server-url.json   # optional
set -euo pipefail
CONF="${MESHCALL_BACKUP_CONF:-$HOME/.meshcall-backup.conf}"
[ -r "$CONF" ] || { echo "missing $CONF (see the header of this script)" >&2; exit 1; }
# shellcheck disable=SC1090
. "$CONF"
: "${MESHCALL_PHONE:?}" "${MESHCALL_PASSWORD:?}"
BACKUP_DIR="${BACKUP_DIR:-$HOME/meshcall-backups}"; KEEP="${KEEP:-14}"; WITH_FILES="${WITH_FILES:-0}"
POINTER="${POINTER:-https://aquibahmed21.github.io/server/server-url.json}"
mkdir -p "$BACKUP_DIR"
URL=$(curl -fsS "$POINTER" | python3 -c 'import sys,json;print(json.load(sys.stdin)["server_url"])')
TOKEN=$(curl -fsS -X POST "$URL/api/login" -H 'Content-Type: application/json' \
  -d "$(P="$MESHCALL_PHONE" W="$MESHCALL_PASSWORD" python3 -c 'import json,os;print(json.dumps({"phone":os.environ["P"],"password":os.environ["W"]}))')" \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
OUT="$BACKUP_DIR/meshcall-$(date +%Y%m%d-%H%M%S).tar"
curl -fS --retry 3 -H "Authorization: Bearer $TOKEN" "$URL/api/admin/backup?files=$WITH_FILES" -o "$OUT.part"
tar tf "$OUT.part" >/dev/null   # refuse a truncated download
mv "$OUT.part" "$OUT"
# shellcheck disable=SC2012
ls -1t "$BACKUP_DIR"/meshcall-*.tar | tail -n +"$((KEEP + 1))" | xargs -r rm -f
echo "Backup saved: $OUT ($(du -h "$OUT" | cut -f1))"
