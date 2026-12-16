# Strata + SemantLink Native Dual-Link Prototype (Rust/Linux + Android)

Wire-compatible native multi-radio bonding engine speaking the exact 36-byte `STRA v1` binary
wire header, IEEE 802.3 CRC-32, systematic XOR-FEC, full two-way bonded TUN routing with NAT
keepalives, and ASD ISM-aligned cryptography running on this Strata Edge Bonding Concentrator
(`server.ts`, HTTP `:3000` + authenticated UDP `:3001`).

## Cryptographic Profile (ASD ISM AACA-Aligned)

- **Mutual Identity Authentication**: `ECDSA P-384 (secp384r1)` with `SHA-384` signatures over canonical handshake transcripts (`/api/strata/identity`, `/api/strata/handshake`).
- **Ephemeral Forward-Secret Key Agreement**: `ECDH P-384 (secp384r1)` deriving a fresh 48-byte shared secret per epoch (zero symmetric keys ever cross the wire).
- **Zero-Drop Automatic Key Rotation**: `/api/strata/handshake/rotate` rotates ephemeral P-384 keys every 300s or 50,000 frames while keeping the previous epoch active for a 30-second grace window so in-flight UDP packets never drop.
- **Session Key Derivation & AEAD**: `SHA-384` transcript salt -> `HKDF-SHA-384` -> 256-bit `AES-256-GCM` payload key (CID bound as AAD) + 256-bit constant-time `HMAC-SHA-256` UDP datagram authentication key.
- **Accreditation Note**: Aligning algorithms with ASD ISM AACAs is the cryptographic foundation. Formal PROTECTED/SECRET field accreditation additionally requires FIPS 140-3 / ASD-evaluated hardware cryptographic modules (TPM/HSM) and formal IRAP assessment.

## Two-Way Bonded TUN Routing & NAT Keepalives

- **Dynamic NAT Endpoint Tracking**: Every 10s, native clients transmit signed `PROBE` NAT keepalives over every active radio (`wwan0` 5G, `eth1` SATCOM, `wlan0` Wi-Fi). If Carrier CGNAT changes a link's IP or UDP port mid-session, `server.ts` re-pins the return route immediately with 0 ms CID drop.
- **Bidirectional Return-Path Bonding**: Return IPv4 packets from the concentrator are encrypted with the active P-384 Epoch `AES-256-GCM` key and mirrored/bonded back down across all live NAT-tracked radio sockets. The Rust `/dev/net/tun` router and Android `StrataVpnService` deduplicate mirrored return packets and inject them straight back into the OS TUN interface.

## Zero-Local-Install Cloud Build (Linux Binary + Android APK via GitHub Actions)

Don't want to install Rust or Android Studio on your own machine?
1. Extract `strata-native-dual-link.tar.gz` into a new GitHub repository (public or private).
2. Move `ci/build-native-artifacts.yml` to `.github/workflows/build-native-artifacts.yml` and push.
3. Open the **Actions** tab on GitHub — within ~3 minutes, download both compiled artifacts:
   - `strata-native-linux-x86_64` (ready-to-run Linux executable)
   - `strata-duallink-android-apk` (`app-debug.apk` ready to install on an Android phone)

---

## 1. Local Build: Rust/Linux Dual-Link Engine

Requirements: Rust 1.78+ (`rustup`), Linux kernel 5.10+ for physical NIC pinning (`SO_BINDTODEVICE`) and `/dev/net/tun`.

```bash
cd rust-linux
cargo test
cargo build --release
sudo setcap cap_net_raw,cap_net_admin+ep ./target/release/strata-native
```

### Start Full Two-Way Linux TUN + P-384 Auto-Rotation Tunnel

```bash
# Start full bidirectional TUN (`strata0`) over physical 5G (`wwan0`) + SATCOM (`eth1`)
./target/release/strata-native tunnel \
  --http-url http://<CONCENTRATOR_IP>:3000 \
  --udp-addr <CONCENTRATOR_IP>:3001 \
  --link0 wwan0 \
  --link1 eth1 \
  --tun-name strata0 \
  --device-id field-vehicle-01

# In a second terminal, assign the TUN IPv4 address & MTU:
sudo ip addr add 10.88.0.2/24 dev strata0
sudo ip link set strata0 mtu 1380 up
```

### Additional Field Commands

```bash
# Live 5G -> SATCOM jamming, XOR-FEC recovery & SemantLink SL failover demo
./target/release/strata-native failover-demo \
  --http-url http://<CONCENTRATOR_IP>:3000 \
  --udp-addr <CONCENTRATOR_IP>:3001 \
  --link0 wwan0 \
  --link1 eth1

# Standalone native Rust UDP Concentrator
STRATA_SESSION_TOKEN="<token>" ./target/release/strata-native concentrator \
  --bind 0.0.0.0:3001 \
  --cid <16-hex-cid> \
  --decrypt-aead
```

---

## 2. Local Build: Android Dual-Radio + Two-Way VpnService App

1. Open `/native/android` in **Android Studio Ladybug (2024.2+)** with Android SDK 35 (API 35 enables `TRANSPORT_SATELLITE`).
2. Build & install onto a physical Android handset with Wi-Fi + 5G active:
   ```bash
   cd android
   ./gradlew assembleDebug
   adb install -r app/build/outputs/apk/debug/app-debug.apk
   ```
3. Launch **Strata Dual-Link**, enter your concentrator HTTP (`:3000`) and UDP (`:3001`) host, and tap **Start System VpnService TUN (10.88.0.2/24)** to establish a full two-way P-384 encrypted bonded tunnel across Wi-Fi + 5G + Satellite NTN.
