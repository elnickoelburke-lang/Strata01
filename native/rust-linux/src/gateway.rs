//! Linux gateway sidecar: lease-checked Unix-socket IPC to a dedicated TUN device.
#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::Command;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

const VERSION: u8 = 1;
const REGISTER: u8 = 1;
const PACKET: u8 = 2;
const UNREGISTER: u8 = 3;
const RETURN_PACKET: u8 = 4;
const HEADER_LEN: usize = 26;
const MAX_FRAME_LEN: usize = 9026;

#[repr(C)]
struct IfReq {
    ifr_name: [u8; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

fn open_tun(name: &str) -> io::Result<std::fs::File> {
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const TUNSETIFF: libc::c_ulong = 0x400454ca;
    let file = OpenOptions::new().read(true).write(true).open("/dev/net/tun")?;
    let mut req = IfReq { ifr_name: [0; libc::IFNAMSIZ], ifr_flags: IFF_TUN | IFF_NO_PI, _pad: [0; 22] };
    req.ifr_name[..name.len()].copy_from_slice(name.as_bytes());
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &req) };
    if rc < 0 { return Err(io::Error::last_os_error()); }
    Ok(file)
}

fn run_ip(args: &[&str]) -> Result<(), String> {
    let status = Command::new("ip").args(args).status()
        .map_err(|e| format!("cannot execute ip command: {e}"))?;
    if !status.success() { return Err(format!("ip command failed: {}", args.join(" "))); }
    Ok(())
}

fn validate_packet(packet: &[u8]) -> Result<(Ipv4Addr, Ipv4Addr), String> {
    if packet.len() < 20 || packet[0] >> 4 != 4 { return Err("not a valid IPv4 packet".into()); }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || ihl > packet.len() { return Err("invalid IPv4 header length".into()); }
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total != packet.len() { return Err("IPv4 total length mismatch".into()); }
    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 { return Err("fragmented IPv4 packets are not supported".into()); }
    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    Ok((src, dst))
}

fn encode_frame(kind: u8, cid: &[u8; 16], address: Ipv4Addr, packet: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(HEADER_LEN + packet.len());
    body.push(VERSION);
    body.push(kind);
    body.extend_from_slice(cid);
    body.extend_from_slice(&address.octets());
    body.extend_from_slice(&(packet.len() as u32).to_be_bytes());
    body.extend_from_slice(packet);
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    frame
}

fn parse_body(body: &[u8]) -> Result<(u8, [u8; 16], Ipv4Addr, &[u8]), String> {
    if body.len() < HEADER_LEN || body[0] != VERSION { return Err("invalid gateway IPC envelope".into()); }
    let kind = body[1];
    let mut cid = [0u8; 16];
    cid.copy_from_slice(&body[2..18]);
    if !cid.iter().all(|b| b.is_ascii_hexdigit()) { return Err("invalid CID in gateway IPC".into()); }
    let address = Ipv4Addr::new(body[18], body[19], body[20], body[21]);
    let length = u32::from_be_bytes([body[22], body[23], body[24], body[25]]) as usize;
    if length != body.len() - HEADER_LEN { return Err("gateway IPC payload length mismatch".into()); }
    Ok((kind, cid, address, &body[HEADER_LEN..]))
}

async fn write_frame(writer: &mut tokio::net::unix::OwnedWriteHalf, frame: &[u8]) -> Result<(), String> {
    writer.write_all(frame).await.map_err(|e| format!("gateway IPC write failed: {e}"))
}

/// Starts the privileged TUN owner. Node remains responsible for session authentication and
/// sends only already-authenticated, lease-checked packets over the restricted Unix socket.
pub async fn run_gateway(socket_path: &str, tun_name: &str, gateway_ipv4: &str, pool_prefix: u8, mtu: u16) -> Result<(), String> {
    if tun_name.is_empty() || tun_name.len() >= 16 || !tun_name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-') {
        return Err("invalid TUN interface name".into());
    }
    let gateway: Ipv4Addr = gateway_ipv4.parse().map_err(|_| "invalid gateway IPv4 address")?;
    if pool_prefix != 24 || !(576..=9000).contains(&mtu) { return Err("gateway requires an IPv4 /24 pool and valid MTU".into()); }
    let forwarding = Command::new("sysctl").args(["-n", "net.ipv4.ip_forward"]).output()
        .map_err(|e| format!("cannot inspect IPv4 forwarding state: {e}"))?;
    if !forwarding.status.success() || String::from_utf8_lossy(&forwarding.stdout).trim() != "1" {
        return Err("IPv4 forwarding is not enabled; run the administrator forwarding setup first".into());
    }
    let nft = Command::new("nft").args(["list", "table", "inet", "strata_gateway"]).status()
        .map_err(|e| format!("cannot inspect Strata nftables gateway table: {e}"))?;
    if !nft.success() {
        return Err("Strata nftables forwarding table is not installed; gateway remains unavailable".into());
    }
    let path = Path::new(socket_path);
    let parent = path.parent().ok_or("gateway socket path must have a parent directory")?;
    fs::create_dir_all(parent).map_err(|e| format!("cannot create gateway runtime directory: {e}"))?;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o750)).map_err(|e| format!("cannot secure gateway runtime directory: {e}"))?;
    if path.exists() { fs::remove_file(path).map_err(|e| format!("cannot remove stale gateway socket: {e}"))?; }

    let debug = std::env::var("STRATA_GATEWAY_DEBUG").map(|value| value == "1").unwrap_or(false);
    let tun = open_tun(tun_name).map_err(|e| format!("cannot open gateway TUN: {e}"))?;
    let cidr = format!("{gateway}/{pool_prefix}");
    run_ip(&["addr", "replace", &cidr, "dev", tun_name])?;
    run_ip(&["link", "set", "dev", tun_name, "mtu", &mtu.to_string(), "up"])?;
    let listener = UnixListener::bind(path).map_err(|e| format!("cannot bind gateway IPC socket: {e}"))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660)).map_err(|e| format!("cannot secure gateway IPC socket: {e}"))?;
    println!("[GATEWAY] TUN {tun_name} at {cidr}, MTU {mtu}; awaiting authenticated Node IPC");

    let flags = unsafe { libc::fcntl(tun.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(tun.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(format!("cannot set gateway TUN nonblocking mode: {}", io::Error::last_os_error()));
    }
    let tun = tokio::io::unix::AsyncFd::new(tun)
        .map_err(|e| format!("cannot register gateway TUN with async I/O: {e}"))?;
    let mut tun_buf = vec![0u8; usize::from(mtu).max(1500)];
    loop {
        let (stream, _) = listener.accept().await.map_err(|e| format!("gateway IPC accept failed: {e}"))?;
        println!("[GATEWAY] Node IPC connected");
        let (mut reader, mut writer) = stream.into_split();
        let mut leases: HashMap<[u8; 16], Ipv4Addr> = HashMap::new();
        let mut owners: HashMap<Ipv4Addr, [u8; 16]> = HashMap::new();
        let mut ipc_buffer = Vec::new();
        'connection: loop {
            let mut stream_chunk = [0u8; 4096];
            tokio::select! {
                read_result = reader.read(&mut stream_chunk) => {
                    let count = match read_result {
                        Ok(0) => {
                            if debug { println!("[GATEWAY] Node IPC reached EOF"); }
                            break 'connection;
                        }
                        Err(error) => {
                            if debug { println!("[GATEWAY] Node IPC read error: {error}"); }
                            break 'connection;
                        }
                        Ok(count) => count,
                    };
                    ipc_buffer.extend_from_slice(&stream_chunk[..count]);
                    if ipc_buffer.len() > MAX_FRAME_LEN * 2 + 8 { break 'connection; }
                    loop {
                        if ipc_buffer.len() < 4 { break; }
                        let frame_len = u32::from_be_bytes([
                            ipc_buffer[0], ipc_buffer[1], ipc_buffer[2], ipc_buffer[3]
                        ]) as usize;
                        if !(HEADER_LEN..=MAX_FRAME_LEN).contains(&frame_len) {
                            if debug { println!("[GATEWAY] invalid IPC frame length {frame_len}"); }
                            break 'connection;
                        }
                        if ipc_buffer.len() < 4 + frame_len { break; }
                        let body = ipc_buffer[4..4 + frame_len].to_vec();
                        ipc_buffer.drain(..4 + frame_len);
                        let (kind, cid, address, payload) = match parse_body(&body) {
                            Ok(parsed) => parsed,
                            Err(error) => {
                                if debug { println!("[GATEWAY] invalid IPC body: {error}"); }
                                break 'connection;
                            }
                        };
                        if debug { println!("[GATEWAY] received IPC kind {kind}, payload {} bytes", payload.len()); }
                        match kind {
                            REGISTER if payload.is_empty() => {
                                let address_text = address.to_string();
                                for selector in [["-D", "-s"], ["-D", "-d"]] {
                                    let status = Command::new("conntrack")
                                        .args([selector[0], selector[1], &address_text])
                                        .status()
                                        .map_err(|e| format!("cannot clear stale conntrack state for lease {address}: {e}"))?;
                                    if status.code().unwrap_or(2) > 1 {
                                        return Err(format!("failed to clear stale conntrack state for lease {address}"));
                                    }
                                }
                                if let Some(previous_cid) = owners.insert(address, cid) {
                                    if previous_cid != cid { leases.remove(&previous_cid); }
                                }
                                leases.insert(cid, address);
                                if debug { println!("[GATEWAY] registered lease address {address}"); }
                            }
                            UNREGISTER if payload.is_empty() => {
                                if leases.get(&cid) == Some(&address) {
                                    leases.remove(&cid);
                                    owners.remove(&address);
                                }
                            }
                            PACKET => {
                                if leases.get(&cid) != Some(&address) {
                                    if debug { println!("[GATEWAY] rejected packet with no matching CID/address lease"); }
                                    break 'connection;
                                }
                                let (source, _) = match validate_packet(payload) {
                                    Ok(pair) => pair,
                                    Err(error) => {
                                        if debug { println!("[GATEWAY] rejected malformed packet: {error}"); }
                                        break 'connection;
                                    }
                                };
                                if source != address || payload.len() > usize::from(mtu) {
                                    if debug { println!("[GATEWAY] rejected packet source/MTU mismatch"); }
                                    break 'connection;
                                }
                                let mut write_guard = match tun.writable().await {
                                    Ok(guard) => guard,
                                    Err(error) => {
                                        if debug { println!("[GATEWAY] TUN writable wait failed: {error}"); }
                                        break 'connection;
                                    }
                                };
                                let write_result = write_guard.try_io(|inner| {
                                    let written = unsafe {
                                        libc::write(inner.get_ref().as_raw_fd(), payload.as_ptr() as *const _, payload.len())
                                    };
                                    if written < 0 { Err(io::Error::last_os_error()) } else { Ok(written as usize) }
                                });
                                match write_result {
                                    Ok(Ok(written)) if written == payload.len() => {}
                                    Ok(Ok(written)) => {
                                        if debug { println!("[GATEWAY] partial TUN injection: {written}/{} bytes", payload.len()); }
                                        break 'connection;
                                    }
                                    Ok(Err(error)) => {
                                        if debug { println!("[GATEWAY] TUN injection error: {error}"); }
                                        break 'connection;
                                    }
                                    Err(_) => continue,
                                }
                                if debug { println!("[GATEWAY] injected {} bytes for lease {address}", payload.len()); }
                            }
                            _ => break 'connection,
                        }
                    }
                }
                tun_result = tun.readable() => {
                    let mut read_guard = tun_result.map_err(|e| format!("gateway TUN readiness failed: {e}"))?;
                    let read_result = read_guard.try_io(|inner| {
                        let count = unsafe {
                            libc::read(inner.get_ref().as_raw_fd(), tun_buf.as_mut_ptr() as *mut _, tun_buf.len())
                        };
                        if count < 0 { Err(io::Error::last_os_error()) } else { Ok(count as usize) }
                    });
                    let count = match read_result {
                        Ok(Ok(count)) => count,
                        Ok(Err(error)) => return Err(format!("gateway TUN read failed: {error}")),
                        Err(_) => continue,
                    };
                    if count == 0 { continue; }
                    let packet = &tun_buf[..count];
                    let (_, destination) = match validate_packet(packet) {
                        Ok(pair) => pair,
                        Err(_) => continue,
                    };
                    let Some(cid) = owners.get(&destination) else { continue; };
                    let frame = encode_frame(RETURN_PACKET, cid, destination, packet);
                    if write_frame(&mut writer, &frame).await.is_err() { break 'connection; }
                    if debug { println!("[GATEWAY] returned {} bytes for lease {destination}", packet.len()); }
                }
            }
        }
        println!("[GATEWAY] Node IPC disconnected; waiting for reconnect");
    }
}


#[cfg(test)]
mod tests {
    use super::{encode_frame, parse_body, validate_packet, PACKET, VERSION};
    use std::net::Ipv4Addr;

    fn packet(source: [u8; 4], destination: [u8; 4], fragment: u16) -> Vec<u8> {
        let mut value = vec![0u8; 20];
        value[0] = 0x45;
        value[2..4].copy_from_slice(&20u16.to_be_bytes());
        value[6..8].copy_from_slice(&fragment.to_be_bytes());
        value[8] = 64;
        value[9] = 17;
        value[12..16].copy_from_slice(&source);
        value[16..20].copy_from_slice(&destination);
        value
    }

    #[test]
    fn gateway_ipc_frame_round_trips_cid_address_and_packet() {
        let cid = *b"0123456789abcdef";
        let ip = packet([10, 88, 0, 10], [1, 1, 1, 1], 0);
        let frame = encode_frame(PACKET, &cid, Ipv4Addr::new(10, 88, 0, 10), &ip);
        let length = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
        assert_eq!(length, frame.len() - 4);
        let (kind, decoded_cid, address, payload) = parse_body(&frame[4..]).unwrap();
        assert_eq!(kind, PACKET);
        assert_eq!(decoded_cid, cid);
        assert_eq!(address, Ipv4Addr::new(10, 88, 0, 10));
        assert_eq!(payload, ip.as_slice());
    }

    #[test]
    fn gateway_rejects_fragmented_and_malformed_ipv4_packets() {
        assert!(validate_packet(&packet([10, 88, 0, 10], [1, 1, 1, 1], 0x2000)).is_err());
        let mut malformed = packet([10, 88, 0, 10], [1, 1, 1, 1], 0);
        malformed[3] = 19;
        assert!(validate_packet(&malformed).is_err());
    }

    #[test]
    fn gateway_rejects_wrong_protocol_version() {
        let cid = *b"0123456789abcdef";
        let frame = encode_frame(PACKET, &cid, Ipv4Addr::new(10, 88, 0, 10), &[]);
        let mut body = frame[4..].to_vec();
        body[0] = VERSION + 1;
        assert!(parse_body(&body).is_err());
    }
}
