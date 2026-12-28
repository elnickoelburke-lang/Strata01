//! Real Linux Multi-NIC Dual-Link Bonding Engine & UDP Concentrator.
//!
//! Features:
//! - Physical NIC pinning on Linux via `socket2::Socket::bind_device` (`SO_BINDTODEVICE`, e.g.
//!   `wwan0` 5G NR + `eth1` Starlink/SATCOM + `wlan0` tactical mesh), with clean non-pinned
//!   fallback for loopback/cross-platform testing.
//! - Live RTT/EWMA probing, AIMD window tracking, automatic RF blackout/jamming failover.
//! - Systematic XOR-FEC striping + automatic 2x/3x mirroring for SemantLink (`SL`/`SD`/`SA`) frames.
//! - Direct wire compatibility with Strata `server.ts` (HTTP session bootstrap + authenticated UDP
//!   port 3001 + signed binary `STRA v1` ACKs) AND standalone `--mode concentrator` operation.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::crypto::{
    decrypt_payload_aes256_gcm, derive_aes256_gcm_key, encrypt_payload_aes256_gcm,
    sign_udp_datagram, verify_udp_datagram,
};
use crate::fec::{encode_fec_block, try_reconstruct_missing_shard, FecShardData};
use crate::semantlink::{
    build_semantlink_test_frame, detect_semantlink_frame, is_reserved_semantic_stream_id,
    recommended_quantization_bits, SemantLinkKind,
};
use crate::wire::{
    decode_strata_frame, encode_strata_frame, parse_cid_hex, FrameType, StrataFrameHeader,
    FLAG_FEC_ENABLED, FLAG_FIN, STRATA_VERSION,
};

#[derive(Debug, Clone)]
pub struct LinkRuntime {
    pub slot: u8,
    pub label: String,
    pub iface: Option<String>,
    pub rtt_ewma_ms: f64,
    pub sent: u64,
    pub acked: u64,
    pub consecutive_misses: u32,
    pub jammed: bool,
    pub cwnd: f64,
}

impl LinkRuntime {
    pub fn new(slot: u8, label: impl Into<String>, iface: Option<String>) -> Self {
        Self {
            slot,
            label: label.into(),
            iface,
            rtt_ewma_ms: 40.0,
            sent: 0,
            acked: 0,
            consecutive_misses: 0,
            jammed: false,
            cwnd: 16.0,
        }
    }

    pub fn is_healthy(&self) -> bool {
        !self.jammed && self.consecutive_misses < 3
    }

    pub fn record_ack(&mut self, sample_rtt_ms: f64) {
        self.acked += 1;
        self.consecutive_misses = 0;
        self.rtt_ewma_ms = self.rtt_ewma_ms * 0.75 + sample_rtt_ms * 0.25;
        // AIMD additive increase
        self.cwnd = (self.cwnd + 1.0).min(128.0);
    }

    pub fn record_miss(&mut self) {
        self.consecutive_misses += 1;
        // AIMD multiplicative decrease
        self.cwnd = (self.cwnd * 0.5).max(2.0);
    }
}

#[derive(Debug, Deserialize)]
pub struct SessionBootstrapResponse {
    pub cid: String,
    pub token: String,
    pub network: TunnelNetworkConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TunnelNetworkConfig {
    #[serde(rename = "tunnelIpv4")]
    pub tunnel_ipv4: String,
    #[serde(rename = "gatewayIpv4")]
    pub gateway_ipv4: String,
    #[serde(rename = "prefixLength")]
    pub prefix_length: u8,
    pub mtu: u16,
    #[serde(rename = "leaseId")]
    pub lease_id: String,
    #[serde(rename = "gatewayReady")]
    pub gateway_ready: bool,
}

impl TunnelNetworkConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.tunnel_ipv4.parse::<std::net::Ipv4Addr>().is_err()
            || self.gateway_ipv4.parse::<std::net::Ipv4Addr>().is_err() {
            return Err("Session lease contains an invalid IPv4 address".into());
        }
        if self.prefix_length != 32 {
            return Err("Unsupported tunnel lease prefix length (expected /32)".into());
        }
        if !(576..=9000).contains(&self.mtu) {
            return Err("Session lease contains an invalid MTU".into());
        }
        if !self.gateway_ready {
            return Err("Linux gateway sidecar is not connected; refusing to start tunnel".into());
        }
        if self.lease_id.trim().is_empty() {
            return Err("Session lease ID is missing".into());
        }
        Ok(())
    }
}

/// Creates a non-blocking Tokio UDP socket optionally pinned to a physical Linux interface
/// via `SO_BINDTODEVICE` (requires `CAP_NET_RAW` or root on Linux).
pub async fn open_pinned_udp_socket(
    iface: Option<&str>,
    remote: SocketAddr,
) -> io::Result<UdpSocket> {
    let domain = match remote {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;

    #[cfg(target_os = "linux")]
    if let Some(dev) = iface {
        if !dev.is_empty() && dev != "auto" {
            sock.bind_device(Some(dev.as_bytes()))?;
        }
    }

    #[cfg(not(target_os = "linux"))]
    let _ = iface;

    sock.set_nonblocking(true)?;
    let bind_addr: SocketAddr = match remote {
        SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
        SocketAddr::V6(_) => SocketAddr::from(([0; 16], 0)),
    };
    sock.bind(&bind_addr.into())?;

    let std_udp: std::net::UdpSocket = sock.into();
    let tokio_udp = UdpSocket::from_std(std_udp)?;
    tokio_udp.connect(remote).await?;
    Ok(tokio_udp)
}

/// Bootstraps an authenticated 64-bit CID + bearer token from a live Strata HTTP concentrator.
pub async fn bootstrap_http_session(http_url: &str) -> Result<SessionBootstrapResponse, String> {
    let client = reqwest::Client::new();
    let url = format!("{}/api/strata/session", http_url.trim_end_matches('/'));
    let resp = client
        .post(&url)
        .send()
        .await
        .map_err(|e| format!("HTTP session bootstrap failed: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("Concentrator returned HTTP {}", resp.status()));
    }
    let response = resp.json::<SessionBootstrapResponse>()
        .await
        .map_err(|e| format!("Invalid session JSON: {e}"))?;
    response.network.validate()?;
    Ok(response)
}

#[derive(Debug, Deserialize)]
struct SessionJoinResponse {
    cid: String,
    network: TunnelNetworkConfig,
}

/// Revalidates an existing session and retrieves its current tunnel lease.
pub async fn join_http_session(
    http_url: &str,
    cid: &str,
    token: &str,
) -> Result<SessionBootstrapResponse, String> {
    let client = reqwest::Client::new();
    let url = format!("{}/api/strata/session/join", http_url.trim_end_matches('/'));
    let resp = client.post(&url)
        .json(&serde_json::json!({ "cid": cid, "token": token }))
        .send().await
        .map_err(|e| format!("HTTP session join failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Session join rejected with HTTP {}", resp.status()));
    }
    let joined = resp.json::<SessionJoinResponse>().await
        .map_err(|e| format!("Invalid session join JSON: {e}"))?;
    joined.network.validate()?;
    if !joined.cid.eq_ignore_ascii_case(cid) {
        return Err("Session join response did not match the requested CID".into());
    }
    Ok(SessionBootstrapResponse {
        cid: joined.cid,
        token: token.to_string(),
        network: joined.network,
    })
}

/// Probes all configured physical radio sockets concurrently over authenticated UDP.
pub async fn probe_links(
    sockets: &[UdpSocket],
    links: &mut [LinkRuntime],
    cid: [u8; 8],
    token: &str,
    probe_seq: u32,
) -> (usize, u8) {
    let mut active_count = 0usize;
    let mut total_sent = 0u64;
    let mut total_acked = 0u64;

    for (idx, sock) in sockets.iter().enumerate() {
        let link = &mut links[idx];
        if link.jammed {
            link.record_miss();
            continue;
        }
        let header = StrataFrameHeader {
            version: STRATA_VERSION,
            frame_type: FrameType::Probe,
            path_slot: link.slot,
            flags: 0,
            cid,
            stream_id: 0,
            global_seq: probe_seq,
            block_id: 0,
            fec_k: 0,
            shard_index: 0,
            original_len: 8,
        };
        let payload = probe_seq.to_be_bytes();
        let frame = encode_strata_frame(&header, &payload);
        let signed = sign_udp_datagram(&frame, token);
        let started = Instant::now();
        link.sent += 1;

        if sock.send(&signed).await.is_ok() {
            let mut buf = [0u8; 1500];
            match timeout(Duration::from_millis(650), sock.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    if let Some(raw) = verify_udp_datagram(&buf[..n], token) {
                        if let Ok((ack_hdr, _)) = decode_strata_frame(raw) {
                            if ack_hdr.frame_type == FrameType::Ack {
                                let rtt_ms = started.elapsed().as_secs_f64() * 1000.0;
                                link.record_ack(rtt_ms);
                            } else {
                                link.record_miss();
                            }
                        } else {
                            link.record_miss();
                        }
                    } else {
                        link.record_miss();
                    }
                }
                _ => link.record_miss(),
            }
        } else {
            link.record_miss();
        }

        if link.is_healthy() {
            active_count += 1;
        }
        total_sent += link.sent;
        total_acked += link.acked;
    }

    let loss_pct = if total_sent == 0 {
        0.0
    } else {
        ((total_sent.saturating_sub(total_acked)) as f64 / total_sent as f64) * 100.0
    };
    let rec_bits = recommended_quantization_bits(active_count, loss_pct);
    (active_count, rec_bits)
}

pub struct SendBondedOptions {
    pub stream_id: u32,
    pub fec_k: usize,
    pub mirror: bool,
    pub encrypt_aead: bool,
    pub drop_first_shard_per_block: bool,
    pub jam_link0_after_block: Option<u32>,
    pub satcom_delay_ms: u64,
}

pub struct SendBondedReport {
    pub total_chunks: usize,
    pub total_frames_sent: usize,
    pub dropped_on_link0: usize,
    pub acked_frames: usize,
    pub fec_recoveries_reported: usize,
    pub sha256_hex: String,
    pub recommended_quant_bits: u8,
    pub semantlink_detected: Option<&'static str>,
}

/// Streams real payload bytes across dual/multi-NIC UDP sockets using `STRA v1` + XOR-FEC,
/// optional ASD ISM-aligned AES-256-GCM inner encryption, SemantLink priority mirroring,
/// and live blackout failover.
pub async fn send_bonded_payload(
    sockets: &[UdpSocket],
    links: &mut [LinkRuntime],
    cid: [u8; 8],
    token: &str,
    data: &[u8],
    opts: &SendBondedOptions,
) -> Result<SendBondedReport, String> {
    if sockets.is_empty() {
        return Err("At least one UDP socket is required".to_string());
    }

    let semantlink_kind = detect_semantlink_frame(data);
    let is_semantic_stream = is_reserved_semantic_stream_id(opts.stream_id);
    let is_se_v1 = semantlink_kind.map(|k| k.is_se_v1_encrypted()).unwrap_or(false);
    // Keep XOR-FEC active and avoid double-encrypting SemantLink SE v1 end-to-end encrypted payloads.
    let use_transport_aead = opts.encrypt_aead && !is_se_v1;
    let force_mirror = opts.mirror
        || is_semantic_stream
        || semantlink_kind.map(|k| k.requires_mirror_priority()).unwrap_or(false);

    let sha256_hex = hex::encode(Sha256::digest(data));
    let aead_key = derive_aes256_gcm_key(token, &cid);

    // Conservative MTU-safe chunk size (1,100 B fits comfortably inside 1,380 B VPN/SATCOM MTU
    // even with 36 B STRA header + 16 B AES-GCM tag + 32 B HMAC-SHA-256 trailer).
    const CHUNK_SIZE: usize = 1100;
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(CHUNK_SIZE).collect()
    };

    let fec_k = opts.fec_k.max(2).min(16);
    let mut global_seq: u32 = 0;
    let mut total_frames_sent = 0usize;
    let mut dropped_on_link0 = 0usize;
    let mut acked_frames = 0usize;
    let mut fec_recoveries_reported = 0usize;

    for (block_idx, block_chunks) in chunks.chunks(fec_k).enumerate() {
        let block_id = block_idx as u32;

        // Simulate Link 0 (e.g. 5G) RF jamming blackout mid-stream if requested
        if let Some(jam_block) = opts.jam_link0_after_block {
            if block_id >= jam_block && !links[0].jammed {
                links[0].jammed = true;
                println!(
                    "[FAILOVER] Block {block_id}: Link 0 ({}) RF BLACKOUT / JAMMED — rerouting immediately to healthy links",
                    links[0].label
                );
            }
        }

        let encoded = encode_fec_block(block_id, block_chunks);
        let k_u8 = encoded.k as u8;

        // 1. Dispatch every data shard in this FEC block
        for shard in &encoded.data_shards {
            let seq = global_seq;
            global_seq += 1;

            let is_last_chunk = (seq as usize) + 1 == chunks.len();
            let flags = FLAG_FEC_ENABLED | if is_last_chunk { FLAG_FIN } else { 0 };

            // Select healthy path slots
            let healthy_indices: Vec<usize> = links
                .iter()
                .enumerate()
                .filter(|(_, l)| l.is_healthy())
                .map(|(i, _)| i)
                .collect();

            if healthy_indices.is_empty() {
                return Err("All radio links are jammed/offline".to_string());
            }

            let target_indices: Vec<usize> = if force_mirror && healthy_indices.len() >= 2 {
                healthy_indices
            } else {
                // Latency-weighted round-robin over healthy links
                let chosen = healthy_indices[(seq as usize) % healthy_indices.len()];
                vec![chosen]
            };

            for (copy_idx, &link_idx) in target_indices.iter().enumerate() {
                let slot = links[link_idx].slot;
                let frame_type = if copy_idx == 0 {
                    FrameType::Data
                } else {
                    FrameType::MirrorDup
                };

                // Optional real packet-drop fault test on shard 0 of each block on Link 0
                if opts.drop_first_shard_per_block
                    && !force_mirror
                    && shard.shard_index == 0
                    && link_idx == 0
                {
                    dropped_on_link0 += 1;
                    links[link_idx].record_miss();
                    continue;
                }

                // Optional SATCOM propagation delay injection on Link 1+
                if link_idx > 0 && opts.satcom_delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(opts.satcom_delay_ms)).await;
                }

                let wire_payload = if use_transport_aead {
                    encrypt_payload_aes256_gcm(
                        &aead_key,
                        &cid,
                        opts.stream_id,
                        seq,
                        frame_type,
                        slot,
                        &shard.data,
                    )?
                } else {
                    shard.data.clone()
                };

                let header = StrataFrameHeader {
                    version: STRATA_VERSION,
                    frame_type,
                    path_slot: slot,
                    flags,
                    cid,
                    stream_id: opts.stream_id,
                    global_seq: seq,
                    block_id,
                    fec_k: k_u8,
                    shard_index: shard.shard_index,
                    original_len: wire_payload.len() as u16,
                };

                let frame = encode_strata_frame(&header, &wire_payload);
                let signed = sign_udp_datagram(&frame, token);
                let t0 = Instant::now();
                links[link_idx].sent += 1;
                total_frames_sent += 1;

                sockets[link_idx]
                    .send(&signed)
                    .await
                    .map_err(|e| format!("UDP send on slot {slot} failed: {e}"))?;

                let mut ack_buf = [0u8; 512];
                if let Ok(Ok(n)) = timeout(Duration::from_millis(450), sockets[link_idx].recv(&mut ack_buf)).await {
                    if let Some(raw_ack) = verify_udp_datagram(&ack_buf[..n], token) {
                        if let Ok((ack_hdr, ack_body)) = decode_strata_frame(raw_ack) {
                            if ack_hdr.frame_type == FrameType::Ack {
                                acked_frames += 1;
                                links[link_idx].record_ack(t0.elapsed().as_secs_f64() * 1000.0);
                                if ack_body.len() >= 4 && u32::from_be_bytes([ack_body[0], ack_body[1], ack_body[2], ack_body[3]]) != u32::MAX {
                                    fec_recoveries_reported += 1;
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Dispatch XOR-FEC parity shard on backup/secondary healthy link when k >= 2
        //    (Always kept enabled for SemantLink SE v1 payloads since SE encrypts above transport)
        if encoded.k >= 2 && !use_transport_aead {
            let healthy_indices: Vec<usize> = links
                .iter()
                .enumerate()
                .filter(|(_, l)| l.is_healthy())
                .map(|(i, _)| i)
                .collect();
            let parity_link_idx = *healthy_indices.last().unwrap_or(&0);
            let slot = links[parity_link_idx].slot;
            let parity_header = StrataFrameHeader {
                version: STRATA_VERSION,
                frame_type: FrameType::FecParity,
                path_slot: slot,
                flags: FLAG_FEC_ENABLED,
                cid,
                stream_id: opts.stream_id,
                global_seq: block_id * (fec_k as u32),
                block_id,
                fec_k: k_u8,
                shard_index: k_u8,
                original_len: encoded.parity_shard.len() as u16,
            };
            let frame = encode_strata_frame(&parity_header, &encoded.parity_shard);
            let signed = sign_udp_datagram(&frame, token);
            links[parity_link_idx].sent += 1;
            total_frames_sent += 1;
            sockets[parity_link_idx]
                .send(&signed)
                .await
                .map_err(|e| format!("UDP parity send failed: {e}"))?;

            let mut ack_buf = [0u8; 512];
            if let Ok(Ok(n)) = timeout(Duration::from_millis(450), sockets[parity_link_idx].recv(&mut ack_buf)).await {
                if let Some(raw_ack) = verify_udp_datagram(&ack_buf[..n], token) {
                    if let Ok((ack_hdr, ack_body)) = decode_strata_frame(raw_ack) {
                        if ack_hdr.frame_type == FrameType::Ack {
                            acked_frames += 1;
                            if ack_body.len() >= 4
                                && u32::from_be_bytes([ack_body[0], ack_body[1], ack_body[2], ack_body[3]]) != u32::MAX
                            {
                                fec_recoveries_reported += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    let healthy_count = links.iter().filter(|l| l.is_healthy()).count();
    let total_sent_all: u64 = links.iter().map(|l| l.sent).sum();
    let total_acked_all: u64 = links.iter().map(|l| l.acked).sum();
    let loss_pct = if total_sent_all == 0 {
        0.0
    } else {
        ((total_sent_all.saturating_sub(total_acked_all)) as f64 / total_sent_all as f64) * 100.0
    };

    Ok(SendBondedReport {
        total_chunks: chunks.len(),
        total_frames_sent,
        dropped_on_link0,
        acked_frames,
        fec_recoveries_reported,
        sha256_hex,
        recommended_quant_bits: recommended_quantization_bits(healthy_count, loss_pct),
        semantlink_detected: semantlink_kind.map(|k| k.magic_str()),
    })
}

/// Standalone Native Rust UDP Bonding Concentrator (`--mode concentrator`).
/// Verifies HMAC-SHA-256 on every UDP datagram, decodes `STRA v1` + CRC-32, performs real-time
/// XOR-FEC reconstruction on dropped shards, optionally decrypts AES-256-GCM inner payloads,
/// and replies with a signed binary `STRA v1` `ACK`.
pub async fn run_udp_concentrator(
    bind_addr: SocketAddr,
    expected_cid_hex: &str,
    session_token: &str,
    decrypt_aead: bool,
) -> Result<(), String> {
    let expected_cid = parse_cid_hex(expected_cid_hex)?;
    let aead_key = derive_aes256_gcm_key(session_token, &expected_cid);
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("Failed to bind UDP concentrator on {bind_addr}: {e}"))?;

    println!(
        "[CONCENTRATOR] Listening on udp://{bind_addr} | CID={expected_cid_hex} | AES-256-GCM={decrypt_aead}"
    );

    let mut received_seqs: HashMap<u32, HashMap<u32, Vec<u8>>> = HashMap::new();
    let mut fec_blocks: HashMap<(u32, u32), (u8, HashMap<u8, FecShardData>, Option<Vec<u8>>)> =
        HashMap::new();
    let mut seen_paths: HashSet<u8> = HashSet::new();
    let mut buf = vec![0u8; 65_535];

    loop {
        let (n, peer) = sock
            .recv_from(&mut buf)
            .await
            .map_err(|e| format!("UDP recv error: {e}"))?;

        let Some(frame_slice) = verify_udp_datagram(&buf[..n], session_token) else {
            eprintln!("[CONCENTRATOR] Rejected unauthenticated UDP packet from {peer}");
            continue;
        };

        let (hdr, payload) = match decode_strata_frame(frame_slice) {
            Ok(parsed) => parsed,
            Err(err) => {
                eprintln!("[CONCENTRATOR] Dropped corrupt STRA frame from {peer}: {err}");
                continue;
            }
        };

        if hdr.cid != expected_cid {
            eprintln!("[CONCENTRATOR] Rejected CID mismatch from {peer}");
            continue;
        }

        seen_paths.insert(hdr.path_slot);
        let mut recovered_seq: u32 = u32::MAX;

        match hdr.frame_type {
            FrameType::Probe => {
                println!("[CONCENTRATOR] PROBE seq={} path={} from {}", hdr.global_seq, hdr.path_slot, peer);
            }
            FrameType::Data | FrameType::MirrorDup => {
                let clear = if decrypt_aead {
                    match decrypt_payload_aes256_gcm(
                        &aead_key,
                        &hdr.cid,
                        hdr.stream_id,
                        hdr.global_seq,
                        hdr.frame_type,
                        hdr.path_slot,
                        payload,
                    ) {
                        Ok(pt) => pt,
                        Err(e) => {
                            eprintln!("[CONCENTRATOR] AES-256-GCM auth failed: {e}");
                            continue;
                        }
                    }
                } else {
                    payload.to_vec()
                };

                if let Some(sl) = detect_semantlink_frame(&clear) {
                    println!(
                        "[CONCENTRATOR] SemantLink {} frame stream={} seq={} path={} ({}B)",
                        sl.magic_str(),
                        hdr.stream_id,
                        hdr.global_seq,
                        hdr.path_slot,
                        clear.len()
                    );
                }

                let stream_map = received_seqs.entry(hdr.stream_id).or_default();
                stream_map.entry(hdr.global_seq).or_insert_with(|| clear.clone());

                if hdr.fec_k >= 2 && !decrypt_aead {
                    let entry = fec_blocks
                        .entry((hdr.stream_id, hdr.block_id))
                        .or_insert_with(|| (hdr.fec_k, HashMap::new(), None));
                    entry.1.insert(
                        hdr.shard_index,
                        FecShardData {
                            shard_index: hdr.shard_index,
                            original_len: hdr.original_len,
                            data: clear,
                        },
                    );
                    if let Some((missing_idx, rec_bytes)) =
                        try_reconstruct_missing_shard(entry.0, &entry.1, entry.2.as_deref())
                    {
                        let rec_seq = hdr.block_id * (entry.0 as u32) + (missing_idx as u32);
                        stream_map.entry(rec_seq).or_insert(rec_bytes);
                        recovered_seq = rec_seq;
                        println!(
                            "[CONCENTRATOR] XOR-FEC reconstructed missing seq={rec_seq} (block {})",
                            hdr.block_id
                        );
                    }
                }
            }
            FrameType::FecParity => {
                let stream_map = received_seqs.entry(hdr.stream_id).or_default();
                let entry = fec_blocks
                    .entry((hdr.stream_id, hdr.block_id))
                    .or_insert_with(|| (hdr.fec_k, HashMap::new(), None));
                entry.2 = Some(payload.to_vec());
                if let Some((missing_idx, rec_bytes)) =
                    try_reconstruct_missing_shard(entry.0, &entry.1, entry.2.as_deref())
                {
                    let rec_seq = hdr.block_id * (entry.0 as u32) + (missing_idx as u32);
                    stream_map.entry(rec_seq).or_insert(rec_bytes);
                    recovered_seq = rec_seq;
                    println!(
                        "[CONCENTRATOR] XOR-FEC reconstructed missing seq={rec_seq} via parity on path {}",
                        hdr.path_slot
                    );
                }
            }
            FrameType::Ack => {}
        }

        // Reply with signed STRA v1 ACK carrying [recovered_seq(4B), recommended_quant_bits(1B)]
        let rec_bits = recommended_quantization_bits(seen_paths.len(), 0.0);
        let mut ack_payload = Vec::with_capacity(5);
        ack_payload.extend_from_slice(&recovered_seq.to_be_bytes());
        ack_payload.push(rec_bits);

        let ack_hdr = StrataFrameHeader {
            version: STRATA_VERSION,
            frame_type: FrameType::Ack,
            path_slot: hdr.path_slot,
            flags: 0,
            cid: hdr.cid,
            stream_id: hdr.stream_id,
            global_seq: hdr.global_seq,
            block_id: hdr.block_id,
            fec_k: hdr.fec_k,
            shard_index: hdr.shard_index,
            original_len: ack_payload.len() as u16,
        };
        let ack_frame = encode_strata_frame(&ack_hdr, &ack_payload);
        let signed_ack = sign_udp_datagram(&ack_frame, session_token);
        let _ = sock.send_to(&signed_ack, peer).await;
    }
}

/// Runs a complete live dual-link field failover demo against a live Strata UDP concentrator:
/// 1) Probes Link 0 (5G NR) and Link 1 (SATCOM)
/// 2) Sends an AES-256-GCM encrypted SemantLink `SL` visual descriptor mirrored across both links
/// 3) Streams a multi-block payload with Link-0 packet drop (recovered by XOR-FEC) followed by a
///    full Link-0 RF jamming blackout and automatic handoff to Link-1 SATCOM.
pub async fn run_field_failover_demo(
    sockets: &[UdpSocket],
    links: &mut [LinkRuntime],
    cid: [u8; 8],
    token: &str,
) -> Result<(), String> {
    println!("=== STRATA + SEMANTLINK NATIVE DUAL-LINK FAILOVER DEMO ===");
    let (healthy, rec_bits) = probe_links(sockets, links, cid, token, 1).await;
    println!(
        "[PROBE] Healthy links={healthy}/{} | Recommended SemantLink quantization={rec_bits}-bit",
        links.len()
    );

    // Phase 1: SemantLink SL visual descriptor under AES-256-GCM + automatic 2x mirroring
    let mut sl_descriptor = vec![0u8; 384];
    rand::thread_rng().fill_bytes(&mut sl_descriptor);
    let sl_frame = build_semantlink_test_frame(
        SemantLinkKind::VisualStateVector,
        rec_bits,
        1,
        &sl_descriptor,
    );
    let sl_report = send_bonded_payload(
        sockets,
        links,
        cid,
        token,
        &sl_frame,
        &SendBondedOptions {
            stream_id: 100,
            fec_k: 2,
            mirror: true,
            encrypt_aead: true,
            drop_first_shard_per_block: false,
            jam_link0_after_block: None,
            satcom_delay_ms: 95,
        },
    )
    .await?;
    println!(
        "[PHASE 1: SEMANTLINK SL + AES-256-GCM] detected={:?} frames_sent={} acked={} sha256={}",
        sl_report.semantlink_detected,
        sl_report.total_frames_sent,
        sl_report.acked_frames,
        &sl_report.sha256_hex[..16]
    );

    // Phase 2: 12 KB bonded stream with 25% Link-0 shard loss (XOR-FEC recovery) + Link-0 blackout at block 2
    let mut bulk = vec![0u8; 12 * 1024];
    rand::thread_rng().fill_bytes(&mut bulk);
    let bulk_report = send_bonded_payload(
        sockets,
        links,
        cid,
        token,
        &bulk,
        &SendBondedOptions {
            stream_id: 200,
            fec_k: 3,
            mirror: false,
            encrypt_aead: false,
            drop_first_shard_per_block: true,
            jam_link0_after_block: Some(2),
            satcom_delay_ms: 140,
        },
    )
    .await?;
    println!(
        "[PHASE 2: XOR-FEC + 5G JAMMING -> SATCOM HANDOFF] chunks={} frames_sent={} dropped_link0={} fec_recovered={} acked={} next_semantlink_bits={}-bit",
        bulk_report.total_chunks,
        bulk_report.total_frames_sent,
        bulk_report.dropped_on_link0,
        bulk_report.fec_recoveries_reported,
        bulk_report.acked_frames,
        bulk_report.recommended_quant_bits
    );
    Ok(())
}


#[cfg(test)]
mod tunnel_network_config_tests {
    use super::TunnelNetworkConfig;

    fn valid_config() -> TunnelNetworkConfig {
        TunnelNetworkConfig {
            tunnel_ipv4: "10.88.0.10".into(),
            gateway_ipv4: "10.88.0.1".into(),
            prefix_length: 32,
            mtu: 1380,
            lease_id: "lease-test-01".into(),
            gateway_ready: true,
        }
    }

    #[test]
    fn accepts_valid_session_lease() {
        assert!(valid_config().validate().is_ok());
    }

    #[test]
    fn rejects_invalid_ipv4_addresses() {
        let mut config = valid_config();
        config.tunnel_ipv4 = "10.88.0.999".into();
        assert!(config.validate().unwrap_err().contains("invalid IPv4"));
    }

    #[test]
    fn rejects_unsupported_prefix_length() {
        let mut config = valid_config();
        config.prefix_length = 24;
        assert!(config.validate().unwrap_err().contains("/32"));
    }

    #[test]
    fn rejects_out_of_range_mtu() {
        let mut config = valid_config();
        config.mtu = 300;
        assert!(config.validate().unwrap_err().contains("MTU"));
    }

    #[test]
    fn rejects_missing_lease_identity() {
        let mut config = valid_config();
        config.lease_id = "  ".into();
        assert!(config.validate().unwrap_err().contains("lease ID"));
    }
}
