# Vita Tailnet — 01.37 development snapshot

Date: 2026-12-06. Source checkpoint for the planned v0.1.0-alpha. Not a final binary release.

## Current implementation
- Single VPK with a Chinese management UI, background Tailnet service, QR authorization, selected IPv4 peers, native interface and route management.
- Existing Wi-Fi and suspend/resume recovery. Earlier 01.35 hardware checks passed real TCP to two peers, repeated wake and WLAN reconnection; these are not final-build acceptance.
- 01.36 removes persistent process-object pinning; 01.37 prevents premature manual stop during cold startup. Cold startup and six exact UDP self-test round trips passed on the device; OFF heartbeat and five-device catalog observed. User reports VitaDeploy coexists without interrupting service.

## Known limitations
- Toolbox2 1.12 (extended memory) can interrupt the background service. Heartbeat remained stale after returning to LiveArea; exact OS termination vs suspension/blocking is not proven. Other enlarged-memory apps may behave similarly. Manual recovery is intended but same-boot recovery in this case has not been verified; a normal reboot may be necessary. Do not force relaunch while the system is unstable.
- Automatic relaunch after OS termination is deliberately deferred. No LowMemMode integration, exit node, or full-traffic VPN.
- Final packaged-build forwarding, additional app coexistence and cold install/signout acceptance remain incomplete. Identity data on FAT is sensitive and not guaranteed encrypted or securely erased.

## Snapshot scope
Only current implementation and selected shared source/build inputs are included. The local research tree, history, personal configuration, logs, credentials, SDK distributions and all binaries/VPKs are excluded. See BUILD.md for incomplete clean-build requirements. The original package manifest is retained as evidence; this commit is not a claim of bit-for-bit reproducibility. No README.md created or changed.
