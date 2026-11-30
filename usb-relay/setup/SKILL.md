---
name: prime-autofill-setup
description: Set up Passport Prime autofill so the bot can log in to sites with passwords the user approves on their Prime. Use when the user plugs a Passport Prime into their own computer and wants the bot to fill logins, over Tailscale.
---

DRAFT for the Foundation plugin. Marked real / stand-in in docs/TAILNET-HELPER.md.

# What this does

The user's Prime is plugged into their computer. A tiny keyless helper there passes encrypted
USB records to the bot's computer over the user's own Tailscale network. The bot's computer holds
the keys and the browser, asks the Prime, and the user taps **Release password** on the Prime for
each login. The password is never on the user's computer or in the chat.

# Rules

- Which device can read a secret: only the Prime and the browser field on the bot's computer. The
  helper moves bytes it cannot read. Never log or store a password or key.
- Never start anything that makes the Prime show a prompt (pairing, first connect, fill) until the
  user says they are standing at the Prime. Say what they will tap and that it times out after 5
  minutes.
- Never enable remote login on the user's computer (no OpenSSH Server, no Tailscale SSH, no RDP).
- No services, no admin, no firewall changes. On Windows the only startup entry is the helper's
  own sign-in shortcut, which `setup-helper.ps1` adds and `-Uninstall` removes. On Linux the helper
  runs in a terminal the user can close.
- Ask for approval once, then run the install step.

# Steps

1. **Tailscale.** Needs the Grok Bot Tailscale plugin connected (so this computer is on the user's
   tailnet) and Tailscale running on the user's computer. If not, ask the user to connect the
   plugin; there is nothing else for them to set up. `scripts/bot-side.sh find` lists devices.
2. **Install the helper** on the user's computer (one approval). Windows: the user pastes the one line the
   plugin's `helper-command windows` prints, once per Windows account. It checks and runs
   `setup-helper.ps1`, which downloads and checks `ql-usb-relay.exe`, installs it in
   `%LOCALAPPDATA%\Foundation\PrimeHelper`, starts it in the background, adds the sign-in shortcut and
   has the helper ask Tailscale for the tailnet-only forward.
   macOS / Linux: copy the binary and `install-helper.sh`, `run-helper.sh`, then
   `./install-helper.sh --bin ./ql-usb-relay --sha256 <hash>` (Linux may need
   `70-passport-prime.rules` once, with sudo, if it cannot open the Prime). Install puts files in
   the user's own folder and lists USB devices; it must show the Passport Prime with a `QL` interface.
   macOS has no build for it yet: build with `install-helper.sh` (needs cargo).
3. **Path check, no Prime prompt.** Windows: the plugin's `check DEVICE` asks the running
   helper whether it can reach the Prime. Linux: `run-helper.sh --test` in a terminal, then here
   `bot-side.sh check DEVICE` and `bot-side.sh dial-test DEVICE`. It prints `dial-test ok`.
4. **Pair (first time only, user at the Prime).** `bot-side.sh invite DEVICE` shows a QR on this
   computer; the user scans it on the Prime (Settings > Quantum Link > Connect new peer > Scan a code).
   On Linux start the helper first without `--test`.
5. **Fill.** With the helper running, run `bot-side.sh serve DEVICE`. The user taps
   **Release password** on the Prime within 5 minutes.
6. **Stop.** Linux: the user closes the helper's terminal; it removes the tailnet forward on exit.
   Windows: the helper stays for the next fill; `-Uninstall` removes it and the forward.

# Why the helper listens

The bot's computer reaches the user's devices by name but (as checked on today's box node) takes no inbound connections, so the
helper cannot dial it. The helper listens on 127.0.0.1 only. The user's own Tailscale
(`tailscale serve --tcp`, tailnet only, one port, removed when the window closes) forwards that
port. Nothing listens on a LAN or public address and no Windows Firewall prompt appears.
`-Direct` listens on the user's Tailscale address instead (may show a firewall prompt).
