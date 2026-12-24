# Native VPN dynamic-service-port candidate — 2026-12-01

## Change

`Sources/SRARelay.m` now routes SideStore connections to the fixed LocalDevVPN peer `10.7.0.1` on either port 62078 or an accepted high port (`49152–65535`) through the existing `IP_BOUND_IF` path. The selected utun must still be uniquely identified by local IPv4 `10.7.1.1`; sockets already explicitly bound by SideStore are left alone; `useLocalVPN` must remain enabled. Other hosts, processes, interfaces and ports bypass the candidate unchanged. Package version in `apelin/build.sh` is `0.3.11~vpnports1`.

No relay destination, VPN settings, system routes, lockdownd state, refresh intent, pairing data, or payload handling was changed. Existing `vpn-bound-connect` diagnostics include the requested TCP port and result without logging packet contents.

## Checks and limits

- `sh -n apelin/build.sh`: passed.
- Source inspection: `SRAPortAllowed` includes 62078 and ports >=49152; native-VPN matching additionally requires executable SideStore, destination `10.7.0.1`, `useLocalVPN`, an unbound TCP socket, and one unique utun IPv4 `10.7.1.1`.
- Candidate has not been compiled or installed. Device toolchain/SDK availability must be checked before build; no device behavior has been exercised for this change.
- The prior SideStore error identifies Image Mounter and ETIMEDOUT, but does not expose its actual destination IP/port. The dynamic-port theory remains a hypothesis until a matching `vpn-bound-connect` line appears for an Image Mounter operation and the service handshake completes.
- Heartbeat, minimuxer readiness, Health Check completion, refresh response and signing-expiry extension remain unverified.
