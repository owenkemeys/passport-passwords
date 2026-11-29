# QLv2 private development assessment — 2026-09-05

Existing Codex GitHub connector successfully reads Foundation-Devices/KeyOS-dev. No additional owner permission is needed for source inspection. Local gh authentication failed, but that is not an access blocker because the native connector works.

## Verified development sources

- KeyOS-dev qlv2: 02589631d574387771083801247ab88a2dc9e5b8.
- Its Cargo.lock pins foundation-api ql-v2-shared-api to 00f74e6df83cc44642262a0089722b04cdcf963f. Use this matched revision, not the newer branch head 7aa6bfb47145af6f19e2e94bb4a4f590eeade679 without a compatibility check.
- api/ql/src/lib.rs exposes subscription, stream open/read/write/finish/reset and RPC wrappers.
- os/ql/src/main.rs and bt_tx_bridge.rs implement a BLE path using BTP chunks. This is real source, not proof of our Windows-to-Prime operation.
- test-apps/gui-app-qlv2 implements pairing UI and echo/download RPCs.
- qlv2-chat and qlv2-hosted-fixes also exist. Names alone are not evidence of readiness or a reason to mix their code.
- foundation-api shared branch has a transport-independent QlPlatform and runtime tests connecting two peers with controlled delay/drop/duplication. This provides an actual protocol test approach for a Windows adapter.
- KeyOS qlv2 os/bt/src/hosted.rs only logs send calls; hosted GUI success does not test a real Bluetooth radio.

## CI and hardware limits

CI run32374194047 at the exact KeyOS pin: hosted build, hosted integration/unit tests, workspace/recovery/atsama5d27 compilation and SDK workspace/user-environment tests passed. Overall run failed: Slint formatting, cargo audit, and production bootloader build. No artifacts were returned for this run. No signed installable firmware was established by this inspection.

api/ql/manifest.toml still has no permissionGroup on the inspected app-facing stream messages. The test app uses companion pairing. Neither source availability nor an employee development experiment implies that third-party grants, ordinary-peer pairing, or production permissions are finished.

The owner's CTO statement that QLv2 USB is not ready remains authoritative as readiness guidance. Existing internal USB implementation merged via PR2138 into qlv2 on August20 does not contradict that: merged source is not a shipped integration.

## Concrete continuation

Develop the Windows QLv2 record adapter and Little Office stream exchange against the matched actual runtime, beginning with a two-peer host test. Reuse the Windows BLE/BTP transport where its contract matches; replace legacy GSTP v1 handling rather than extending it with new app messages. Prove a snapshot and returned task ID, then reconnect/replay bounds. This can proceed without flashing Prime. A physical test remains a separate decision once a usable firmware build and its pairing/permission behavior are established. No firmware, device, pairing, repositories, or upstream issues were modified in this investigation.

Sources:
- https://github.com/Foundation-Devices/KeyOS-dev/tree/02589631d574387771083801247ab88a2dc9e5b8
- https://github.com/Foundation-Devices/foundation-api/tree/00f74e6df83cc44642262a0089722b04cdcf963f
- https://github.com/Foundation-Devices/KeyOS-dev/actions/runs/32374194047
- https://github.com/Foundation-Devices/KeyOS-dev/pull/2138
