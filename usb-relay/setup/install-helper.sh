#!/bin/bash
# SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Puts the Passport Prime USB helper in ~/.local/share/foundation-prime-helper (macOS and Linux).
# No service, no firewall change, no sudo. Give it a prebuilt binary, or it builds from source
# with cargo. With --tray-bin it also installs Passport Prime Helper, the tray app that runs the
# helper where you can see it (it adds itself to your applications menu when it first starts).
# Nothing is started. Exits non-zero only if installing failed.
#   install-helper.sh [--bin /path/to/ql-usb-relay] [--sha256 HEX] [--src /path/to/usb-relay]
#                     [--tray-bin /path/to/passport-prime-helper --tray-sha256 HEX]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dest=${INSTALL_DIR:-$HOME/.local/share/foundation-prime-helper}
bin=""; sha=""; src="$here/.."; tray=""; tray_sha=""
while [ $# -gt 0 ]; do
  case "$1" in
    --bin) bin=$2; shift 2;; --sha256) sha=$2; shift 2;; --src) src=$2; shift 2;;
    --tray-bin) tray=$2; shift 2;; --tray-sha256) tray_sha=$2; shift 2;;
    *) echo "unknown option: $1" >&2; exit 2;;
  esac
done
if [ -z "$bin" ]; then
  command -v cargo >/dev/null || { echo "No prebuilt binary given and cargo is not installed." >&2; exit 1; }
  (cd "$src" && cargo build --release)
  bin="$src/target/release/ql-usb-relay"
fi
check() { # file, expected sha256 (empty: not checked)
  [ -z "$2" ] && return 0
  actual=$( (sha256sum "$1" 2>/dev/null || shasum -a 256 "$1") | cut -d' ' -f1)
  [ "$actual" = "$2" ] || { echo "checksum does not match for $1 ($actual)" >&2; exit 1; }
}
check "$bin" "$sha"
[ -n "$tray" ] && check "$tray" "$tray_sha"
mkdir -p "$dest"
install -m 755 "$bin" "$dest/ql-usb-relay"
[ -n "$tray" ] && install -m 755 "$tray" "$dest/passport-prime-helper"
install -m 755 "$here/run-helper.sh" "$dest/run-helper.sh"
echo "Installed to $dest"
if [ "$(uname)" = Linux ] && [ ! -e /etc/udev/rules.d/70-passport-prime.rules ]; then
  echo "Linux: if --list below says it cannot open the Prime, install setup/70-passport-prime.rules into /etc/udev/rules.d/ (needs sudo) and replug the Prime."
fi
# Only a report: the Prime may not be plugged in yet, and the test mode doesn't need it.
"$dest/ql-usb-relay" --list || echo "The Prime isn't visible yet; plug it in and unlock it before the real start (the --test start doesn't need it)."
