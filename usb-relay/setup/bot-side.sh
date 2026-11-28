#!/bin/bash
# SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The bot's-computer end of Prime autofill over Tailscale. The USB helper on the user's computer
# listens (see run-helper.*); this computer dials it by Tailscale name, so it needs no inbound
# access. Keys stay here, in the bridge's state file.
#
#   bot-side.sh find                       list the user's tailnet devices (name, OS, online)
#   bot-side.sh check DEVICE [PORT]        name resolves, device online, port reachable (no USB, no prompt)
#   bot-side.sh dial-test DEVICE [PORT]    echo one record through the helper started with --test
#   bot-side.sh invite DEVICE [PORT]       show the pairing QR (the user scans it on the Prime)
#   bot-side.sh serve DEVICE [PORT]        run the bridge for the browser extension. THE FIRST CALL
#                                          ASKS THE PRIME FOR APPROVAL: only when the user is at it.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
bridge=${BRIDGE:-$here/../../host-bridge/target/release/passwords-ql-bridge}
state=${STATE:-$HOME/.config/passwords-ql/grok-bot.state}
cmd=${1:-}; device=${2:-}; port=${3:-19876}

case "$cmd" in
  find)
    tailscale status --json | python3 -c '
import json,sys
d=json.load(sys.stdin)
for p in d["Peer"].values():
    print(("online " if p["Online"] else "offline"), p["OS"].ljust(8), p["DNSName"].rstrip(".").split(".")[0])'
    ;;
  check)
    [ -n "$device" ] || { echo "usage: $0 check DEVICE [PORT]" >&2; exit 2; }
    ip=$(tailscale ip -4 "$device" 2>/dev/null || true)
    [ -n "$ip" ] || { echo "$device is not a device on this tailnet" >&2; exit 1; }
    echo "$device is $ip"
    if timeout 10 bash -c "echo > /dev/tcp/$ip/$port" 2>/dev/null; then
      echo "port $port is open: the helper is listening"
    else
      echo "port $port is not reachable: the helper is not running, or Tailscale on $device is not publishing it" >&2
      exit 1
    fi
    ;;
  dial-test) exec "$bridge" --state "$state" --connect "$device:$port" dial-test;;
  invite)    shift 3 || true; exec "$bridge" --state "$state" --connect "$device:$port" invite "$@";;
  serve)     shift 3 || true; exec "$bridge" --state "$state" --connect "$device:$port" serve "$@";;
  *) sed -n '5,18p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2;;
esac
