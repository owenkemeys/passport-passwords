#!/bin/bash
# SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Runs the Passport Prime USB helper in the foreground (macOS and Linux). Ctrl+C stops it.
# No service, no firewall change.
#
# Default ("serve" mode): the helper listens on 127.0.0.1 only. Your own Tailscale publishes that
# port to your tailnet (tailnet only, never the internet) while this runs and removes it on exit.
#
#   --test         check the network path only: no USB and no Prime prompt
#   --direct       skip `tailscale serve`; listen on this computer's Tailscale address instead
#   --connect-to   dial out to host:port instead (only if your bot's computer accepts inbound)
#   --port N       default 19876
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
helper="$here/ql-usb-relay"
port=19876; test_only=0; direct=0; connect_to=""
while [ $# -gt 0 ]; do
  case "$1" in
    --port) port=$2; shift 2;;
    --test) test_only=1; shift;;
    --direct) direct=1; shift;;
    --connect-to) connect_to=$2; shift 2;;
    *) echo "unknown option: $1" >&2; exit 2;;
  esac
done
[ -x "$helper" ] || { echo "ql-usb-relay is not next to this script ($here)" >&2; exit 1; }

ts=$(command -v tailscale || true)
[ -z "$ts" ] && [ -x /Applications/Tailscale.app/Contents/MacOS/Tailscale ] && ts=/Applications/Tailscale.app/Contents/MacOS/Tailscale
[ -n "$ts" ] || { echo "Tailscale is not installed on this computer." >&2; exit 1; }
state=$("$ts" status --json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["BackendState"]); print(d["Self"]["DNSName"].rstrip(".")); print(next(i for i in d["Self"]["TailscaleIPs"] if ":" not in i))')
backend=$(echo "$state" | sed -n 1p); name=$(echo "$state" | sed -n 2p); ip=$(echo "$state" | sed -n 3p)
[ "$backend" = Running ] || { echo "Tailscale is not connected (state: $backend). Connect it first." >&2; exit 1; }
echo "This computer on your tailnet: $name ($ip)"

flags=(); [ "$test_only" = 1 ] && flags+=(--dial-only)
if [ -n "$connect_to" ]; then exec "$helper" "${flags[@]}" --connect "$connect_to"; fi
if [ "$direct" = 1 ]; then exec "$helper" "${flags[@]}" --listen "$ip:$port"; fi

"$ts" serve --tcp="$port" off >/dev/null 2>&1 || true
"$ts" serve --bg --tcp "$port" "tcp://127.0.0.1:$port"
trap '"$ts" serve --tcp="$port" off >/dev/null 2>&1 || true; echo "Removed the tailnet forward for port $port."' EXIT
echo "Tailscale now forwards tailnet port $port to this helper. Your bot reaches it as $name:$port"
"$helper" "${flags[@]}" --listen "127.0.0.1:$port"
