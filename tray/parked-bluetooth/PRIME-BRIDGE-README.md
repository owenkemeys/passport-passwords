# Prime Bridge

An experimental Windows tray companion for Passport Prime. Windows sends a harmless connection-test request over Bluetooth; the Prime test app displays it; a physical tap approves or rejects it; Windows authenticates the response. The tray uses Foundation's original logo.

**This is not yet a hardware-proven connection.** Stock KeyOS 1.4.0 does not route these experimental messages. The test requires the included KeyOS extension, an explicitly chosen test device, and physical acceptance. No firmware is flashed and no Envoy pairing is removed by the installer or tray app. KeyOS 1.4.0 accepts only one QuantumLink companion; do not unpair a daily-use device casually to test this.

## What's here

- `windows/`: native Windows BLE NUS discovery, GATT notifications and ordered writes, bounded Foundation BTP framing, Foundation-logo tray, connection-test controls and DPAPI-protected per-user identity.
- `protocol/`: the real Foundation API 5.9.0 GSTP/ML-DSA/ML-KEM endpoint and the shared approval gate. No substitute encryption or fake approval.
- `prime-app/`: native KeyOS approval screen and explicit public-identity export. The small IPC contract is shared verbatim with the service.
- `scripts/extend-api.py`, `scripts/extend-keyos.py`: exact-base, experiment-only source extensions. Existing wallet, backup and onboarding message behavior is unchanged. Private tags 60000/60001 require proper allocation before public integration.
- `artifacts/`: packages and verification evidence. Not source-controlled or public.

## Experiment flow

1. On an authorized test firmware/device, open **Bridge Test** and grant its test permission. Export its **public pairing identity** to Airlock. This one-time provisioning file contains public data only; it is not the live request transport.
2. Open Prime Bridge from the tray or Start menu. Find and connect to Prime, then import `prime-bridge-public-identity.txt`.
3. Pair only if this test Prime is unpaired. The Windows identity is encrypted with DPAPI for the current Windows user. Pairing is never interpreted as approval.
4. Send a connection test. Approve or reject on Prime within 45 seconds. Windows must report the authenticated matching result. Nothing is executed.
5. Repeat with rejection, timeout and a Bluetooth disconnect. None may report approval. Reconnect requires importing/pinning the public identity again, but retains the same protected Windows identity.

The test app must remain visible. Leaving it cancels local approval; a new request requires another physical decision. The service accepts a decision only from the process that subscribed to receive the request. This is a test-only permission, not a production authorization framework. Any future Little Office or command integration needs its own identity, action binding and enforcement design.

## Build and checks

Windows requires .NET SDK 9, Rust/MSVC and the Windows SDK. The package is self-contained for .NET. Source pins: KeyOS v1.4.0 `eb2c2edb3131ea1f69fa5fcda665bbd957f09de9`; Foundation API 5.9.0 `a0615c64c778d615f83344d4e73600f4cdfe3f03`; Foundation PQCrypto `ebadf71214f67cb970242fa1053b4acb65767737`. Git on Windows can turn PQClean symlinks into text files; `prepare-pqcrypto.ps1` materializes those files in a project-local dependency copy, leaving the shared Cargo cache untouched.

Run `cargo test --manifest-path protocol/Cargo.toml`, `dotnet run --project windows-tests/Bridge.Tests.csproj`, then release builds. Copy `prime-bridge-protocol.exe` beside `PrimeBridge.exe`. `PrimeBridge.exe --diagnose <json-path>` performs a read-only scan; `--render <png-path>` renders the control panel in a non-activating offscreen test window. Neither is evidence of hardware approval.

The existing Linux SDK VM builds the device package with `scripts/prepare-vm.sh` and `scripts/build-prime.sh`. It uses an isolated SDK; it never changes the Little Office SDK or signing identity. Firmware integration remains a separate build and deployment gate.

The first Windows package is installed and running. The signed native app and exact-base source patches are under `artifacts/`; ARM and host service checks passed. See `VERIFICATION.md` for the evidence and remaining physical tests. Stock firmware cannot carry Little Office snapshots through this extension: it requires compatible firmware, and the present test messages intentionally contain no task data.

## Rollback and scope

The installer creates a versioned folder under the current user's local Programs directory, a Start menu shortcut, and a tray process. It does not enable startup or change Bluetooth settings. Exit from the tray before removing the installed version. The previous shortcut, when present, is backed up beside the installed version. Pairing identity is retained separately under local app data; deleting it would require pairing again and is not part of ordinary uninstall.

The app exposes no network listener and no command-execution endpoint. It does not integrate with Little Office yet. No public release, firmware installation, device reset, wallet action or secret access is included.
