//! Full Two-Way Linux TUN Router + NAT Keepalive & Automatic P-384 Key Rotation Loop.
//!
//! Opens a real Linux `/dev/net/tun` Layer-3 interface (`strata0`, MTU 1380), encrypts every
//! outbound IPv4 packet with the active P-384 Epoch `AES-256-GCM` key, stripes/mirrors it across
//! all physical NIC UDP sockets (`wwan0` 5G + `eth1` SATCOM), receives return-path bonded UDP
//! datagrams on every link concurrently, deduplicates mirrored copies, decrypts `AES-256-GCM`,
//! and writes decrypted return IPv4 packets straight back into `/dev/net/tun`.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::time::interval;

use crate::bonding::{open_pinned_udp_socket, LinkRuntime, TunnelNetworkConfig};
use crate::crypto::{decrypt_payload_aes256_gcm, encrypt_payload_aes256_gcm};
use crate::p384::{perform_p384_handshake_or_rotate, EpochKeyRing};
use crate::wire::{decode_strata_frame, encode_strata_frame, FrameType, StrataFrameHeader, STRATA_VERSION};

pub const TWO_WAY_TUN_STREAM_ID: u32 = 8800;
const NAT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

#[cfg(target_os = "linux")]
mod linux_tun {
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::unix::io::AsRawFd;

    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const TUNSETIFF: libc::c_ulong = 0x400454ca;

    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; libc::IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    pub fn open_tun_device(dev_name: &str) -> io::Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")?;

        let mut ifr = IfReq {
            ifr_name: [0u8; libc::IFNAMSIZ],
            ifr_flags: IFF_TUN | IFF_NO_PI,
            _pad: [0u8; 22],
        };
        let bytes = dev_name.as_bytes();
        let copy_len = bytes.len().min(libc::IFNAMSIZ - 1);
        ifr.ifr_name[..copy_len].copy_from_slice(&bytes[..copy_len]);

        let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &ifr) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(file)
    }
}

fn run_ip(args: &[&str]) -> Result<(), String> {
    let status = Command::new("ip").args(args).status()
        .map_err(|e| format!("cannot execute ip command: {e}"))?;
    if !status.success() {
        return Err(format!("ip command failed: {}", args.join(" ")));
    }
    Ok(())
}

async fn preserve_http_control_routes(http_url: &str) -> Result<(), String> {
    let url = reqwest::Url::parse(http_url).map_err(|e| format!("invalid HTTP control URL: {e}"))?;
    let host = url.host_str().ok_or("HTTP control URL has no host")?;
    let port = url.port_or_known_default().ok_or("HTTP control URL has no port")?;
    let addresses = tokio::net::lookup_host((host, port)).await
        .map_err(|e| format!("cannot resolve HTTP control host before TUN routing: {e}"))?;
    let mut preserved = 0usize;
    for address in addresses {
        let IpAddr::V4(ip) = address.ip() else { continue; };
        if ip.is_loopback() { continue; }
        let ip_text = ip.to_string();
        let output = Command::new("ip").args(["route", "get", &ip_text]).output()
            .map_err(|e| format!("cannot inspect existing route to control host {ip}: {e}"))?;
        if !output.status.success() {
            return Err(format!("no existing physical route to HTTP control host {ip}"));
        }
        let route = String::from_utf8_lossy(&output.stdout);
        let words: Vec<&str> = route.split_whitespace().collect();
        let dev = words.windows(2).find(|pair| pair[0] == "dev").map(|pair| pair[1])
            .ok_or_else(|| format!("cannot determine physical route device for control host {ip}"))?;
        let via = words.windows(2).find(|pair| pair[0] == "via").map(|pair| pair[1]);
        let destination = format!("{ip}/32");
        if let Some(gateway) = via {
            run_ip(&["route", "replace", &destination, "via", gateway, "dev", dev])?;
        } else {
            run_ip(&["route", "replace", &destination, "dev", dev])?;
        }
        preserved += 1;
    }
    if preserved == 0 && host.parse::<IpAddr>().map(|ip| !ip.is_loopback()).unwrap_or(true) {
        return Err("no IPv4 control-host route could be preserved before enabling the TUN default route".into());
    }
    Ok(())
}

/// Runs a complete bidirectional bonded tunnel session with:
/// - Initial mutual ECDSA P-384 + ephemeral ECDH P-384 handshake (Epoch 1)
/// - 10-second NAT keepalive probes on every physical radio NIC (`wwan0` + `eth1`)
/// - Automatic zero-drop P-384 key rotation every 300s / 50,000 frames (30s grace window)
/// - Full two-way encrypted return-path packet reception & deduplication
pub async fn run_two_way_bonded_tunnel(
    http_url: &str,
    udp_addr: SocketAddr,
    link0: &str,
    link1: &str,
    device_id: &str,
    cid_hex: &str,
    cid_bytes: [u8; 8],
    token: &str,
    tun_name: &str,
    network: &TunnelNetworkConfig,
) -> Result<(), String> {
    network.validate()?;
    if tun_name.is_empty() || tun_name.len() >= 16 ||
        !tun_name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-') {
        return Err("Invalid Linux TUN interface name".into());
    }
    let ring = Arc::new(Mutex::new(EpochKeyRing::generate(device_id)?));
    {
        let mut r = ring.lock().await;
        let epoch1 =
            perform_p384_handshake_or_rotate(&mut r, http_url, cid_hex, &cid_bytes, token, false)
                .await?;
        println!(
            "[P-384] Mutual ECDSA/ECDH handshake complete | Epoch {} | keyfp={} | device={}",
            epoch1.epoch, epoch1.key_fingerprint, device_id
        );
    }

    let s0 = Arc::new(
        open_pinned_udp_socket(Some(link0), udp_addr)
            .await
            .map_err(|e| format!("Link 0 ({link0}) UDP bind failed: {e}"))?,
    );
    let s1 = Arc::new(
        open_pinned_udp_socket(Some(link1), udp_addr)
            .await
            .map_err(|e| format!("Link 1 ({link1}) UDP bind failed: {e}"))?,
    );
    let sockets = vec![s0.clone(), s1.clone()];
    let links = Arc::new(Mutex::new(vec![
        LinkRuntime::new(0, format!("5G ({link0})"), Some(link0.to_string())),
        LinkRuntime::new(1, format!("SATCOM ({link1})"), Some(link1.to_string())),
    ]));

    // Background Task 1: Periodic NAT Keepalives (10s) + Automatic Zero-Drop P-384 Key Rotation
    let ka_ring = ring.clone();
    let ka_sockets = sockets.clone();
    let ka_http = http_url.to_string();
    let ka_cid_hex = cid_hex.to_string();
    let ka_token = token.to_string();
    tokio::spawn(async move {
        let mut ticker = interval(NAT_KEEPALIVE_INTERVAL);
        let mut seq: u32 = 1;
        loop {
            ticker.tick().await;
            let mut r = ka_ring.lock().await;
            if r.needs_rotation() {
                match perform_p384_handshake_or_rotate(
                    &mut r,
                    &ka_http,
                    &ka_cid_hex,
                    &cid_bytes,
                    &ka_token,
                    true,
                )
                .await
                {
                    Ok(k) => println!(
                        "[P-384 ROTATE] Zero-drop rotation succeeded -> Epoch {} (keyfp={})",
                        k.epoch, k.key_fingerprint
                    ),
                    Err(e) => eprintln!("[P-384 ROTATE] Rotation error: {e}"),
                }
            }
            let epoch = r.current.as_ref().map(|k| k.epoch).unwrap_or(0);
            for (slot, sock) in ka_sockets.iter().enumerate() {
                let hdr = StrataFrameHeader {
                    version: STRATA_VERSION,
                    frame_type: FrameType::Probe,
                    path_slot: slot as u8,
                    flags: ((epoch & 0x3f) as u8) << 2,
                    cid: cid_bytes,
                    stream_id: 0,
                    global_seq: seq,
                    block_id: epoch,
                    fec_k: 0,
                    shard_index: 0,
                    original_len: 4,
                };
                let frame = encode_strata_frame(&hdr, &[b'K', b'A', slot as u8, (seq & 0xff) as u8]);
                if let Ok(signed) = r.sign_datagram(&frame) {
                    let _ = sock.send(&signed).await;
                }
            }
            seq = seq.wrapping_add(1);
        }
    });

    // Background Task 2: Return-Path Bonded Receiver across ALL physical radio sockets
    let seen_return_seqs = Arc::new(Mutex::new(HashSet::<u32>::new()));
    #[cfg(target_os = "linux")]
    let tun_file_opt = match linux_tun::open_tun_device(tun_name) {
        Ok(f) => {
            use std::process::Command;
            let address = Command::new("ip")
                .args(["addr", "replace", &format!("{}/32", network.tunnel_ipv4),
                       "peer", &format!("{}/32", network.gateway_ipv4), "dev", tun_name])
                .status()
                .map_err(|e| format!("[TUN] Failed to configure leased address: {e}"))?;
            if !address.success() {
                return Err("[TUN] ip addr rejected the session lease configuration".into());
            }
            let link = Command::new("ip")
                .args(["link", "set", "dev", tun_name, "mtu", &network.mtu.to_string(), "up"])
                .status()
                .map_err(|e| format!("[TUN] Failed to activate interface: {e}"))?;
            if !link.success() {
                return Err("[TUN] ip link rejected the leased MTU/interface configuration".into());
            }
            preserve_http_control_routes(http_url).await?;
            run_ip(&["route", "add", "default", "dev", tun_name, "metric", "5"])?;
            println!(
                "[TUN] Opened {tun_name} with leased address {}/32, peer {}/32, MTU {}; IPv4 default route uses the verified gateway and HTTP control-host routes remain pinned to the physical path.",
                network.tunnel_ipv4, network.gateway_ipv4, network.mtu
            );
            Some(Arc::new(f))
        }
        Err(e) => {
            return Err(format!(
                "[TUN] Could not open /dev/net/tun `{tun_name}` ({e}); refusing to continue in echo-verification mode"
            ));
        }
    };

    #[cfg(not(target_os = "linux"))]
    {
        let _ = tun_name;
        let _ = network;
        return Err("The bonded TUN client currently requires Linux".into());
    }

    for (slot_idx, sock) in sockets.iter().enumerate() {
        let rx_sock = sock.clone();
        let rx_ring = ring.clone();
        let rx_seen = seen_return_seqs.clone();
        let rx_links = links.clone();
        #[cfg(target_os = "linux")]
        let rx_tun = tun_file_opt.clone();

        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let Ok(n) = rx_sock.recv(&mut buf).await else {
                    continue;
                };
                let verified = {
                    let r = rx_ring.lock().await;
                    r.verify_datagram(&buf[..n])
                        .map(|(f, ep, aead)| (f.to_vec(), ep, aead))
                };
                let Some((raw_frame, epoch, aead_key)) = verified else {
                    continue;
                };
                let Ok((hdr, payload)) = decode_strata_frame(&raw_frame) else {
                    continue;
                };

                if hdr.frame_type == FrameType::Ack {
                    let mut lk = rx_links.lock().await;
                    if let Some(link) = lk.get_mut(slot_idx) {
                        link.record_ack(25.0);
                    }
                    continue;
                }

                if hdr.frame_type == FrameType::Data || hdr.frame_type == FrameType::MirrorDup {
                    // Deduplicate mirrored return packets arriving across 5G + SATCOM simultaneously
                    {
                        let mut seen = rx_seen.lock().await;
                        if seen.contains(&hdr.global_seq) {
                            continue;
                        }
                        if seen.len() > 8192 {
                            seen.clear();
                        }
                        seen.insert(hdr.global_seq);
                    }

                    match decrypt_payload_aes256_gcm(
                        &aead_key,
                        &hdr.cid,
                        hdr.stream_id,
                        hdr.global_seq,
                        hdr.frame_type,
                        hdr.path_slot,
                        payload,
                    ) {
                        Ok(clear_ip) => {
                            #[cfg(target_os = "linux")]
                            if let Some(tun) = &rx_tun {
                                use std::io::Write;
                                let _ = (&**tun).write_all(&clear_ip);
                            }
                            println!(
                                "[RETURN RX] Decrypted {}B IPv4 return packet via Slot {} (Epoch {}, seq={})",
                                clear_ip.len(),
                                slot_idx,
                                epoch,
                                hdr.global_seq
                            );
                        }
                        Err(e) => eprintln!("[RETURN RX] AES-256-GCM decrypt failed: {e}"),
                    }
                }
            }
        });
    }

    // Main Outbound Loop: Read IPv4 packets from Linux TUN (or send periodic two-way test pings)
    #[cfg(target_os = "linux")]
    if let Some(tun) = tun_file_opt {
        use std::io::Read;
        let mut ip_buf = vec![0u8; 1500];
        let mut out_seq: u32 = 1;
        loop {
            let n = (&*tun)
                .read(&mut ip_buf)
                .map_err(|e| format!("TUN read error: {e}"))?;
            if n == 0 {
                continue;
            }
            let pkt = &ip_buf[..n];
            let (epoch, aead_key) = {
                let r = ring.lock().await;
                let k = r.current.as_ref().unwrap();
                (k.epoch, k.aead_key)
            };

            // Mirror outbound TUN packets across all active links for 0 ms RF blackout survival
            for (slot_idx, sock) in sockets.iter().enumerate() {
                let ftype = if slot_idx == 0 {
                    FrameType::Data
                } else {
                    FrameType::MirrorDup
                };
                let ct = encrypt_payload_aes256_gcm(
                    &aead_key,
                    &cid_bytes,
                    TWO_WAY_TUN_STREAM_ID,
                    out_seq,
                    ftype,
                    slot_idx as u8,
                    pkt,
                )?;
                let hdr = StrataFrameHeader {
                    version: STRATA_VERSION,
                    frame_type: ftype,
                    path_slot: slot_idx as u8,
                    flags: ((epoch & 0x3f) as u8) << 2,
                    cid: cid_bytes,
                    stream_id: TWO_WAY_TUN_STREAM_ID,
                    global_seq: out_seq,
                    block_id: epoch,
                    fec_k: 1,
                    shard_index: 0,
                    original_len: ct.len() as u16,
                };
                let frame = encode_strata_frame(&hdr, &ct);
                let signed = ring.lock().await.sign_datagram(&frame)?;
                let _ = sock.send(&signed).await;
            }
            out_seq = out_seq.wrapping_add(1);
        }
    }

    // Cross-platform / non-root fallback: send an authenticated two-way TUN echo verification burst
    let mut demo_ip = vec![0u8; 44];
    demo_ip[0] = 0x45;
    demo_ip[2..4].copy_from_slice(&(44u16).to_be_bytes());
    demo_ip[8] = 64;
    demo_ip[9] = 17;
    demo_ip[12..16].copy_from_slice(&[10, 88, 0, 2]);
    demo_ip[16..20].copy_from_slice(&[10, 88, 0, 1]);
    demo_ip[20..44].copy_from_slice(b"STRATA-RUST-TWO-WAY-ECHO");

    let (epoch, aead_key) = {
        let r = ring.lock().await;
        let k = r.current.as_ref().unwrap();
        (k.epoch, k.aead_key)
    };
    let ct = encrypt_payload_aes256_gcm(
        &aead_key,
        &cid_bytes,
        TWO_WAY_TUN_STREAM_ID,
        1,
        FrameType::Data,
        0,
        &demo_ip,
    )?;
    let hdr = StrataFrameHeader {
        version: STRATA_VERSION,
        frame_type: FrameType::Data,
        path_slot: 0,
        flags: ((epoch & 0x3f) as u8) << 2,
        cid: cid_bytes,
        stream_id: TWO_WAY_TUN_STREAM_ID,
        global_seq: 1,
        block_id: epoch,
        fec_k: 1,
        shard_index: 0,
        original_len: ct.len() as u16,
    };
    let signed = ring.lock().await.sign_datagram(&encode_strata_frame(&hdr, &ct))?;
    s0.send(&signed).await.map_err(|e| format!("Send error: {e}"))?;
    println!("[TUNNEL] Dispatched P-384 encrypted two-way TUN packet; awaiting return echo & keepalives (Ctrl-C to exit)...");
    tokio::signal::ctrl_c()
        .await
        .map_err(|e| format!("Signal error: {e}"))?;
    Ok(())
}
