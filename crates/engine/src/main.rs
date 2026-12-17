use base64::{engine::general_purpose::STANDARD as B64, Engine};
use boringtun::{noise::{Tunn, TunnResult}, x25519::{PublicKey, StaticSecret}};
use std::{error::Error, fs, io::Write, net::{Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket},
    process::Command, sync::{atomic::{AtomicBool, Ordering::Relaxed}, mpsc, Arc, Mutex}, thread, time::Duration};

const NAME: &str = "Nexlan";
const PORT: u16 = 51820;
type R<T> = Result<T, Box<dyn Error>>;

fn main() -> R<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["keygen"] => keygen(),
        ["test-peer", key] => test_peer(key),
        [me, peer, key, endpoint] => run(me.parse()?, peer.parse()?, key, endpoint),
        _ => Err("usage: nexlan-engine keygen | test-peer <public-key> | <my-ip> <peer-ip> <peer-public-key> <peer-host:port>".into()),
    }
}

fn keygen() -> R<()> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|e| e.to_string())?;
    let secret = StaticSecret::from(bytes);
    // create_new: never overwrite an existing identity.
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open("private.key")?;
    file.write_all(B64.encode(secret.to_bytes()).as_bytes())?;
    println!("Public key (give this to the other PC): {}", B64.encode(PublicKey::from(&secret).as_bytes()));
    Ok(())
}

fn key32(text: &str) -> R<[u8; 32]> {
    B64.decode(text.trim())?.try_into().map_err(|_| "a key must be 32 bytes".into())
}

fn netsh(args: &[&str]) -> R<()> {
    for _ in 0..10 {
        if Command::new("netsh").args(["interface", "ipv4"]).args(args).status()?.success() { return Ok(()); }
        thread::sleep(Duration::from_millis(500));
    }
    Err("netsh could not configure the adapter".into())
}

fn run(me: Ipv4Addr, peer: Ipv4Addr, peer_key: &str, endpoint: &str) -> R<()> {
    let secret = StaticSecret::from(key32(&fs::read_to_string("private.key")?)?);
    let remote: SocketAddr = endpoint.to_socket_addrs()?.find(|a| a.is_ipv4()).ok_or("no IPv4 endpoint")?;
    let tunn = Arc::new(Mutex::new(Tunn::new(secret, PublicKey::from(key32(peer_key)?), None, Some(25), 1, None)?));

    let udp = Arc::new(UdpSocket::bind(("0.0.0.0", PORT))?);
    udp.set_read_timeout(Some(Duration::from_millis(500)))?;

    let dll = std::env::current_exe()?.with_file_name("wintun.dll");
    let lib = unsafe { wintun::load_from_path(&dll) }?;
    let adapter = wintun::Adapter::create(&lib, NAME, NAME, None)
        .map_err(|e| format!("cannot create adapter (run as Administrator): {e}"))?;
    netsh(&["set", "address", &format!("name={NAME}"), "source=static", &format!("address={me}"), "mask=255.255.255.0"])?;
    netsh(&["set", "subinterface", NAME, "mtu=1420", "store=active"])?;
    let session = Arc::new(adapter.start_session(wintun::MAX_RING_CAPACITY)?);
    let stop = Arc::new(AtomicBool::new(false));

    // Windows -> encrypt -> peer
    let outbound = {
        let (session, tunn, udp) = (session.clone(), tunn.clone(), udp.clone());
        thread::spawn(move || {
            let mut out = vec![0u8; 65600];
            while let Ok(packet) = session.receive_blocking() {
                let p = packet.bytes();
                if p.len() < 20 || p[0] >> 4 != 4 { continue; } // IPv4 only
                let dst = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
                // Broadcast and multicast go too, for LAN game discovery.
                if !(dst == peer || dst.is_broadcast() || dst.is_multicast() || dst.octets()[3] == 255) { continue; }
                if let TunnResult::WriteToNetwork(data) = tunn.lock().unwrap().encapsulate(p, &mut out) {
                    let _ = udp.send_to(data, remote);
                }
            }
        })
    };

    // peer -> decrypt -> Windows
    let inbound = {
        let (session, tunn, udp, stop) = (session.clone(), tunn.clone(), udp.clone(), stop.clone());
        thread::spawn(move || {
            let (mut buf, mut out) = (vec![0u8; 65600], vec![0u8; 65600]);
            while !stop.load(Relaxed) {
                // Errors here are timeouts or Windows ICMP resets; keep listening.
                let Ok((n, from)) = udp.recv_from(&mut buf) else { continue };
                if from != remote { continue; }
                let mut input: &[u8] = &buf[..n];
                loop {
                    match tunn.lock().unwrap().decapsulate(Some(from.ip()), input, &mut out) {
                        TunnResult::WriteToNetwork(data) => { let _ = udp.send_to(data, remote); input = &[]; continue; }
                        // Accept only packets the peer sent from its own virtual address.
                        TunnResult::WriteToTunnelV4(data, src) if src == peer => {
                            if let Ok(mut packet) = session.allocate_send_packet(data.len() as u16) {
                                packet.bytes_mut().copy_from_slice(data);
                                session.send_packet(packet);
                            }
                        }
                        _ => {}
                    }
                    break;
                }
            }
        })
    };

    let (tx, rx) = mpsc::channel();
    ctrlc::set_handler(move || { let _ = tx.send(()); })?;
    println!("Tunnel running: {me} <-> {peer}. Press Ctrl+C to stop.");
    let mut out = [0u8; 2048];
    let mut ticks = 0u32;
    while rx.recv_timeout(Duration::from_millis(250)).is_err() {
        let mut t = tunn.lock().unwrap();
        if let TunnResult::WriteToNetwork(data) = t.update_timers(&mut out) { let _ = udp.send_to(data, remote); }
        ticks += 1;
        if ticks % 20 == 0 {
            match t.stats().0 {
                Some(age) => println!("Connected, last handshake {}s ago", age.as_secs()),
                None => println!("Waiting for handshake..."),
            }
        }
    }
    stop.store(true, Relaxed);
    session.shutdown()?;
    let _ = (outbound.join(), inbound.join());
    Ok(())
}

// Single-PC test only: a WireGuard peer with no adapter that answers pings.
fn test_peer(peer_key: &str) -> R<()> {
    let secret = StaticSecret::from(key32(&fs::read_to_string("private.key")?)?);
    let mut tunn = Tunn::new(secret, PublicKey::from(key32(peer_key)?), None, None, 2, None)?;
    let udp = UdpSocket::bind(("127.0.0.1", PORT + 1))?;
    println!("Test peer listening on 127.0.0.1:{}", PORT + 1);
    let (mut buf, mut out, mut enc) = (vec![0u8; 65600], vec![0u8; 65600], vec![0u8; 65600]);
    loop {
        let Ok((n, from)) = udp.recv_from(&mut buf) else { continue };
        let mut input: &[u8] = &buf[..n];
        loop {
            match tunn.decapsulate(Some(from.ip()), input, &mut out) {
                TunnResult::WriteToNetwork(data) => { udp.send_to(data, from)?; input = &[]; continue; }
                TunnResult::WriteToTunnelV4(p, _) => {
                    if let Some(reply) = echo_reply(p) {
                        if let TunnResult::WriteToNetwork(data) = tunn.encapsulate(&reply, &mut enc) {
                            udp.send_to(data, from)?;
                            println!("Answered a ping");
                        }
                    }
                }
                TunnResult::Err(e) => println!("Rejected a packet: {e:?}"),
                _ => {}
            }
            break;
        }
    }
}

fn echo_reply(p: &[u8]) -> Option<Vec<u8>> {
    if p.len() < 20 { return None; }
    let h = (p[0] & 15) as usize * 4;
    if p[9] != 1 || p.len() < h + 8 || p[h] != 8 { return None; } // ICMP echo request only
    let mut r = p.to_vec();
    r[12..16].copy_from_slice(&p[16..20]);
    r[16..20].copy_from_slice(&p[12..16]);
    r[h] = 0;
    // The type changed from 8 to 0, so adjust the ICMP checksum to match.
    let sum = u16::from_be_bytes([p[h + 2], p[h + 3]]) as u32 + 0x0800;
    r[h + 2..h + 4].copy_from_slice(&(((sum & 0xffff) + (sum >> 16)) as u16).to_be_bytes());
    Some(r)
}
