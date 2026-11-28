<!--
SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
SPDX-License-Identifier: GPL-3.0-or-later
-->

# Prime autofill over Tailscale

Goal: a user who already has Tailscale between their devices uses Prime autofill with their bot
installing a small helper. No Foundation relay.

## Which device can read the password

Only the Prime and the browser on the bot's computer. The helper (`usb-relay/`) moves QL's
encrypted records and has no keys. Tailscale carries them encrypted a second time. The pairing keys
live in the bridge's state file on the bot's computer.

## Design

```
Prime --USB-- ql-usb-relay (user's computer, keyless, listens on 127.0.0.1)
                 ^  tailscale serve --tcp 19876 (user's own Tailscale, tailnet only)
                 |
bot's computer: passwords-ql-bridge --connect <device-name>:19876  --> browser
```

Why the helper listens instead of dialing out: the bot's computer reaches tailnet hosts by name but
takes no inbound connections. Checked on this box: its Tailscale node has Shields Up, and inbound
TCP is dropped even through `tailscale serve`. Tailscale's own forwarder terminates the connection
inside `tailscaled`, so the user's computer needs no firewall change and nothing binds a LAN or
public address. Direct dial-out (`--connect`) still works wherever the bot's computer accepts
inbound, and is kept for that.

## Pieces

| Piece | Status | Real or stand-in |
| --- | --- | --- |
| `ql-usb-relay` `--listen` / `--connect` with redial, newest connection wins, stale-claim handling | works | real (users run it) |
| `run-helper.*` (serve mode, cleanup on exit) and `install-helper.*` | works on Linux and Windows (serve run without admin) | real, ships with the plugin |
| Bridge `--accept` / `--connect` | works | real |
| `bot-side.sh` | works | real, becomes a plugin script |
| `SKILL.md` | draft | real once the plugin exists |
| Delivering the helper binary by file copy from the bot's computer, checked by SHA-256 | works | stand-in for signed Foundation releases per OS |
| macOS build | not built | gap |
| Jarvis `ql-byte-splice.py` and `laptop-rendezvous.sh` | works | stand-in, retire once the helper listens |

## Helper hardening

- `--listen` refuses everything but loopback and Tailscale addresses (100.64.0.0/10, fd7a:115c:a1e0::/48).
- The USB interface is claimed per session and released after it. A claim held by another process
  is retried for 10 s, then reported. Stale records and halted endpoints from an earlier session are cleared.
- With `--listen`, a new connection replaces a dead session that still holds the USB interface.
- With `--connect`, redial backs off from 1 s to 30 s.
- A stranger on the tailnet who connects gains nothing: the QL handshake needs the paired Prime's keys.

## Tested without a Prime prompt

- Loopback: helper dials / listens against the bridge's `dial-test`, refusals, newest connection wins.
- Real tailnet: box to Jarvis through `tailscale serve` onto a loopback helper, by name: `dial-test ok`.
- Real tailnet: Jarvis and the box could not connect to the box's own listener (Shields Up).
- Windows: `ql-usb-relay.exe` install with checksum, refusal of non-Tailscale addresses, loopback listen and echo.
- Windows laptop, real tailnet: `run-helper.ps1 -Test` (no admin) published port 19876 with `tailscale serve`; the box dialed personalos:19876 and `dial-test ok`; the serve entry was removed on exit.
- Not tested: a fill through the new path (needs a Prime prompt), macOS.
