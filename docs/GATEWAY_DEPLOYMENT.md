# Strata Linux Gateway Deployment

The gateway is a separate privileged process. The Node.js concentrator remains unprivileged and retains ownership of session authentication, CID/token validation, P-384/AES-GCM verification, lease allocation, UDP peer tracking, and return-path encryption.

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
   ```

3. Install `deploy/systemd/strata-gateway.service` into `/etc/systemd/system/`, then enable it:

   ```sh
   sudo systemctl daemon-reload
   sudo systemctl enable --now strata-gateway.service
   ```

   The sidecar creates `/run/strata/gateway.sock` with group access for `strata`. The Node service must be restarted after group membership changes.

4. Configure the administrator-selected upstream interface. Do not guess the interface name:

   ```sh
   STRATA_GATEWAY_UPLINK=<physical-uplink-interface> \
     sudo --preserve-env=STRATA_GATEWAY_UPLINK \
     /path/to/Strata01/scripts/gateway/configure-forwarding.sh
   ```

5. Start/restart the Node concentrator with `STRATA_GATEWAY_SOCKET=/run/strata/gateway.sock`. Session bootstrap and join responses report `network.gatewayReady=true` only while the sidecar IPC socket is connected. Android and Linux clients refuse to establish the tunnel if it is false.

## Data-path boundaries

- The sidecar accepts a CID registration followed by a packet. It checks that the packet source matches the registered leased address before TUN injection.
- Return packets are mapped by destination address to the registered CID. Node independently checks that the CID is still active and that the destination matches its current lease before encrypting and sending over live bonded UDP peers.
- IPC frames are length-delimited and bounded. Malformed frames, unknown lease ownership, fragments, and source-address mismatches are rejected.
- Sidecar disconnects cause the Node process to fail closed for tunnel stream 8800; there is no echo fallback.
- The Linux client preserves a physical route to the HTTP control host before installing the TUN default route. Its bonded UDP sockets remain pinned to the configured physical interfaces.
- The Android VPN protects its outer UDP sockets from being routed back into the VPN.

## Limitations and validation

The first gateway release is IPv4-only and does not advertise a custom DNS server. The nftables script intentionally blocks access to private/internal destinations; administrators must not widen those rules without an explicit security review.

CI unit tests and builds do not prove live forwarding. Before production use, run a privileged Linux network-namespace integration test with two client leases, a controlled upstream service, NAT return traffic, duplicate delivery, lease revocation, and sidecar restart. Physical Android/Linux device validation is a separate acceptance step.
