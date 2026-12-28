# Strata Linux Gateway Architecture Contract

Status: design contract for the first real Internet gateway implementation.
Scope: IPv4 first. IPv6 is explicitly out of scope until the full path is implemented and tested.

## 1. Current verified state

- The UDP ingress in `server.ts` authenticates the STRA datagram, resolves the CID to a session, validates the frame, decrypts stream `8800`, then swaps IPv4 source and destination addresses and dispatches the packet back to the session's live UDP peers.
- That behavior is an echo test. It does not forward packets to an upstream network.
- Android currently configures `10.88.0.2/24` and a default IPv4 route. The Linux client documentation also uses `10.88.0.2/24`.
- `/api/strata/session` currently returns CID, token, client IP observation, server time, and authenticated-device metadata. It does not allocate a tunnel address.
- Multiple clients therefore cannot safely share the current fixed tunnel address in a routed gateway.

## 2. Target data path

1. Client VPN/TUN reads an IPv4 packet.
2. Client encrypts it and sends authenticated STRA frames over its available bonded UDP paths.
3. Node UDP ingress authenticates the CID/session and datagram, validates the frame, decrypts the payload, validates the IPv4 packet, and deduplicates mirrored copies.
4. Node validates that the packet source address equals the tunnel IPv4 address leased to that session.
5. Node sends a framed packet plus session CID to a local gateway sidecar over a permission-restricted Unix-domain socket.
6. The gateway sidecar writes the packet to a dedicated Linux TUN interface.
7. The Linux kernel forwards the packet through the configured upstream interface; forwarding and NAT are enabled by an explicit deployment script/configuration.
8. Return traffic is routed by the kernel back to the gateway TUN interface.
9. The sidecar reads each return packet, validates its IPv4 destination, looks up the destination address in the active lease table, and sends the packet plus CID to Node over the local IPC channel.
10. Node dispatches the return packet through that session's existing authenticated, encrypted, bonded UDP peer endpoints.
11. Client decrypts the return packet and writes it to its local TUN interface.

## 3. Session tunnel-address lease contract

The session bootstrap must allocate a unique address from a configured tunnel pool and return an explicit network configuration. Proposed response fields:

- `tunnelIpv4`: unique client address, for example `10.88.0.10`.
- `gatewayIpv4`: gateway-side TUN address, for example `10.88.0.1`.
- `prefixLength`: initially `32` for the client host route; server-side pool/routing configuration remains deployment-controlled.
- `mtu`: initially `1380`, consistent with the existing transport ceiling.
- `dnsServers`: omitted until an actual DNS forwarding/resolution path exists; never advertise a nonfunctional resolver.
- `leaseId` and `leaseExpiresAt`: opaque lease identity and expiry metadata, not credentials.

Address allocation requirements:

- Allocate atomically; never assign one address to two live sessions.
- Reserve network, gateway, broadcast, and infrastructure addresses.
- Bind the lease to the authenticated session CID and token lifecycle.
- Release leases on explicit session teardown and expire abandoned leases using a bounded TTL.
- Session join must reuse the existing session lease, not allocate a second address.
- Reject client packets whose source IPv4 does not match that session's lease.
- Reject return packets whose destination has no active lease.
- Persist or reconstruct lease state safely across service restart; do not silently reassign an address while stale kernel/NAT state may remain.

## 4. Gateway sidecar and IPC

Use a dedicated Linux gateway process for TUN ownership and kernel integration. Node remains the authority for session authentication, CID ownership, UDP peer tracking, cryptographic verification, and per-session return dispatch.

IPC requirements:

- Use a Unix-domain socket in a root-owned runtime directory with restrictive permissions.
- Use a versioned, length-delimited message envelope containing message type, CID, packet length, and packet bytes.
- Validate maximum frame size and IPv4 packet length before allocation or TUN writes.
- Gateway must not trust a CID or packet merely because it arrived over IPC; Node is the trusted producer, while the gateway still validates CID/address lease consistency against the lease table.
- Gateway-to-Node return messages must include the destination tunnel IPv4; Node must independently resolve it to an active CID before dispatch.
- Apply bounded queues and explicit backpressure; packet loss under overload must be observable rather than unbounded memory growth.
- On sidecar disconnect, gateway forwarding is unavailable and Node must fail closed for stream `8800`; do not fall back to echo behavior.

## 5. Linux forwarding and NAT

The gateway TUN interface is the kernel's ingress/egress boundary. Deployment must explicitly configure:

- TUN interface creation, address, MTU, and link state.
- IPv4 forwarding.
- A narrow nftables ruleset for forwarding from the Strata TUN to the selected upstream interface.
- Stateful masquerade/SNAT for the Strata client pool.
- Return routing from the upstream interface to the Strata TUN.
- Firewall rules preventing unintended access to host-management, loopback, link-local, and private infrastructure ranges unless an administrator explicitly allows them.
- Deterministic cleanup on service stop and idempotent re-application on restart.

Do not run arbitrary shell commands derived from client packets, CID values, or API input. Interface names and upstream routes must come from validated administrator configuration.

## 6. Client changes

Android:

- Replace the hard-coded `10.88.0.2/24` with the leased address returned by authenticated session bootstrap.
- Add only the routes supported by the gateway. The default route is enabled only when the IPv4 gateway path is operational.
- Configure DNS only after a real DNS forwarding path is implemented and tested.
- Fail VPN establishment if the lease is missing, invalid, expired, or incompatible with the selected transport contract.

Linux:

- Extend `SessionBootstrapResponse` to parse the lease/network fields.
- Configure the local TUN address and routes from validated bootstrap data, or require an explicit administrator-provided configuration that exactly matches the lease.
- Do not silently start a tunnel with an arbitrary static client address.
- Keep the TUN-open failure fail-closed behavior merged in PR #3.

## 7. Security and correctness gates

- Authenticate and validate the STRA frame before any packet reaches the gateway.
- Deduplicate mirrored copies before TUN injection; deduplication keys must be scoped by CID, stream, and sequence/epoch as appropriate.
- Validate IPv4 version, IHL, total length, and packet bounds; reject malformed or fragmented traffic unless fragment handling is explicitly supported.
- Enforce per-session source-address ownership to prevent spoofing.
- Enforce destination lease ownership on return traffic.
- Bound packet size to the negotiated MTU and account for STRA, authentication, and encryption overhead.
- Keep gateway privileges isolated: only the sidecar receives the capabilities needed for TUN and network configuration; the web process should not run as root.
- Record counters for accepted, rejected, malformed, duplicate, forwarded, returned, dropped, and queue-overflow packets without logging packet payloads or session tokens.

## 8. Delivery sequence

1. Add an IPv4 lease allocator and bootstrap/join contract with unit tests.
2. Update Android and Linux clients to consume the assigned address; retain explicit fail-closed behavior.
3. Add the gateway sidecar IPC protocol and fake-TUN integration tests.
4. Add Linux TUN injection/return capture and lease-aware routing.
5. Add deployment scripts and nftables configuration with safe validation and cleanup.
6. Add an end-to-end integration test using network namespaces, a test upstream, NAT, and a client TUN.
7. Only then enable the production gateway route; keep echo tests separately named as diagnostics.

## 9. Acceptance criteria

- Two simultaneous clients receive distinct tunnel IPv4 addresses.
- A client cannot inject packets using another client's leased source address.
- A client packet reaches a controlled upstream test service through the gateway and NAT.
- The upstream response returns to the correct client over the bonded encrypted transport.
- Mirrored duplicate frames cause only one upstream packet.
- Expired/revoked sessions cannot inject packets or receive return packets.
- Sidecar failure, lease exhaustion, malformed packets, and queue overflow fail closed and produce observable diagnostics.
- CI integration tests pass; physical-device validation remains a separate acceptance stage.

## 10. Explicit non-goals for the first release

- IPv6 tunnelling.
- DNS interception or DNS proxying until implemented and validated.
- Arbitrary LAN access or access to host-management networks.
- Multi-tenant routing policies beyond per-session isolation and the configured upstream.
- Claiming production VPN readiness based solely on echo tests, unit tests, or emulator success.
