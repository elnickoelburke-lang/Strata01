# Strata Linux Gateway Deployment

Install the host prerequisites (`iproute2`, `nftables`, and `conntrack`/`conntrack-tools`) before setup. The gateway is a separate privileged process. The Node.js concentrator remains unprivileged and retains ownership of session authentication, CID/token validation, P-384/AES-GCM verification, lease allocation, UDP peer tracking, and return-path encryption.

## Components

- `strata-native gateway`: owns the Linux TUN device and a restricted Unix-domain IPC socket.
- `GatewayIpcClient`: Node-side IPC client. It forwards only packets that have passed STRA authentication, IPv4 validation, source-lease validation, and mirrored-frame deduplication.
- `configure-forwarding.sh`: administrator-run IPv4 forwarding and nftables masquerade setup. It blocks forwarding to private, loopback, link-local, and carrier-grade NAT destination ranges by default.

## Host setup

1. Install the Linux binary as `/usr/local/bin/strata-native`.
2. Create the dedicated IPC group and add the unprivileged Node service account to it:

   ```sh
   sudo groupadd --system strata
   sudo usermod -aG strata <node-service-user>
   sudo install -d -m 0750 /etc/strata
   sudo tee /etc/strata/gateway.env >/dev/null <<'ENV'
   STRATA_GATEWAY_UPLINK=eth0
   STRATA_GATEWAY_TUN=strata-gw0
   STRATA_TUNNEL_POOL_CIDR=10.88.0.0/24
   STRATA_GATEWAY_IPV4=10.88.0.1
   STRATA_GATEWAY_MTU=1380
   ENV
   ```

   Replace `eth0` with the actual upstream interface. Keep the pool, gateway address, and MTU consistent with the Node server's `STRATA_TUNNEL_POOL_CIDR` and `STRATA_TUNNEL_MTU` settings.

3. Install the forwarding scripts and systemd unit, then enable it:

   ```sh
   sudo install -D scripts/gateway/configure-forwarding.sh /usr/local/lib/strata/configure-forwarding.sh
   sudo install -D scripts/gateway/cleanup-forwarding.sh /usr/local/lib/strata/cleanup-forwarding.sh
   sudo install -D deploy/systemd/strata-gateway.service /etc/systemd/system/strata-gateway.service
   ```

   Then enable it:

   ```sh
   sudo systemctl daemon-reload
   sudo systemctl enable --now strata-gateway.service
   ```

   The sidecar creates `/run/strata/gateway.sock` with group access for `strata`. The Node service must be restarted after group membership changes.

4. Start/restart the Node concentrator with `STRATA_GATEWAY_SOCKET=/run/strata/gateway.sock`. Session bootstrap and join responses report `network.gatewayReady=true` only while the sidecar IPC socket is connected. Android and Linux clients refuse to establish the tunnel if it is false.

## Data-path boundaries

- The sidecar accepts a CID registration followed by a packet. It checks that the packet source matches the registered leased address before TUN injection.
- Return packets are mapped by destination address to the registered CID. Node independently checks that the CID is still active and that the destination matches its current lease before encrypting and sending over live bonded UDP peers.
- IPC frames are length-delimited and bounded. Malformed frames, unknown lease ownership, fragments, and source-address mismatches are rejected.
- Sidecar disconnects cause the Node process to fail closed for tunnel stream 8800; there is no echo fallback. The authenticated `GET /api/strata/gateway/status` endpoint reports connection state and bounded-queue packet drops.
- The sidecar clears stale conntrack entries when a new CID claims a released tunnel address, preventing old NAT flows from being delivered to a new lease owner.
- The Linux client preserves a physical route to the HTTP control host before installing the TUN default route. Its bonded UDP sockets remain pinned to the configured physical interfaces.
- The Android VPN protects its outer UDP sockets from being routed back into the VPN.

## Limitations and validation

The first gateway release is IPv4-only and does not advertise a custom DNS server. The nftables script intentionally blocks access to private/internal destinations; administrators must not widen those rules without an explicit security review.

CI includes a privileged Linux network-namespace integration test with two client leases, a controlled upstream UDP service, NAT, and return traffic through Node IPC. This validates the core gateway path on the CI host, but it does not replace deployment-host validation, duplicate/revocation/restart stress tests, or physical Android/Linux device validation.
