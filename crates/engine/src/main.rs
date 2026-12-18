use base64::{engine::general_purpose::STANDARD as B64, Engine};
use boringtun::{noise::{Tunn, TunnResult}, x25519::{PublicKey, StaticSecret}};
use serde_json::{json, Value};
use std::{collections::HashMap, error::Error, fs, net::{Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket}, path::PathBuf, process::Command,
    sync::{atomic::{AtomicBool, Ordering::Relaxed}, mpsc, Arc, Mutex, RwLock}, thread, time::{Duration, Instant}};

type R<T> = Result<T, Box<dyn Error>>;
const NAME: &str = "Nexlan";

struct Peer { id: i64, ip: Ipv4Addr, tunn: Mutex<Tunn>, ep: Mutex<Option<SocketAddr>>, direct: Mutex<Option<Instant>>, relayed: Mutex<Option<Instant>> }
type Peers = Arc<RwLock<HashMap<i64, Arc<Peer>>>>;

fn dir() -> PathBuf {
    std::env::var("NEXLAN_DIR").map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(std::env::var("APPDATA").unwrap_or_default()).join("com.nexlan.desktop"))
}
fn server() -> R<String> {
    let url = std::env::var("NEXLAN_SERVER").unwrap_or_else(|_| "http://127.0.0.1:8080".into());
    if url.starts_with("https://") || url.starts_with("http://127.0.0.1:") { Ok(url) } else { Err("the server address must use https".into()) }
}
fn secret() -> R<StaticSecret> {
    let file = dir().join("device.key");
    let bytes: [u8; 32] = match fs::read(&file) {
        Ok(b) => b.try_into().map_err(|_| "device.key is damaged")?,
        Err(_) => {
            let mut b = [0u8; 32];
            getrandom::getrandom(&mut b)
                .map_err(|e| std::io::Error::new(
                    std::io::ErrorKind::Other,
                    e.to_string(),
                ))?;
            fs::create_dir_all(dir())?;
            fs::write(&file, b)?;
            b
        }
    };
    Ok(StaticSecret::from(bytes))
}
fn key32(text: &str) -> R<[u8; 32]> { B64.decode(text.trim())?.try_into().map_err(|_| "a key must be 32 bytes".into()) }

fn main() -> R<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["join", id, pw] => join(id, pw),
        ["run"] => run(false),
        ["run", "--echo"] => run(true),
        _ => Err("usage: nexlan-engine run [--echo] | join <network-id> <password>".into()),
    }
}

// Joins a network for a second test identity (set NEXLAN_DIR to keep it apart from the app's).
fn join(id: &str, password: &str) -> R<()> {
    let body = json!({ "password": password, "device": "test-peer", "public_key": B64.encode(PublicKey::from(&secret()?).as_bytes()) });
    let v: Value = ureq::post(&format!("{}/networks/{}/join", server()?, id.to_uppercase())).send_json(body)
        .map_err(|e| e.to_string())?.into_json()?;
    fs::write(dir().join("session.json"), serde_json::to_vec(&v)?)?;
    println!("Joined as {}", v["ip"]);
    Ok(())
}

fn netsh(args: &[&str]) -> R<()> {
    for _ in 0..10 {
        if Command::new("netsh").args(["interface", "ipv4"]).args(args).status()?.success() { return Ok(()); }
        thread::sleep(Duration::from_millis(500));
    }
    Err("netsh could not configure the adapter".into())
}

// Always try the direct address (this also punches the NAT); add the relay until a direct reply has arrived.
fn send(udp: &UdpSocket, relay: SocketAddr, peer: &Peer, data: &[u8]) {
    if let Some(ep) = *peer.ep.lock().unwrap() { let _ = udp.send_to(data, ep); }
    if !peer.direct.lock().unwrap().is_some_and(|t| t.elapsed() < Duration::from_secs(10)) {
        let mut m = vec![b'F']; m.extend(peer.id.to_be_bytes()); m.extend(data);
        let _ = udp.send_to(&m, relay);
    }
}

fn update(peers: &Peers, v: &Value, me: i64, secret: &StaticSecret, force_relay: bool) {
    let list = v["members"].as_array().cloned().unwrap_or_default();
    let mut map = peers.write().unwrap();
    map.retain(|id, _| list.iter().any(|m| m["id"].as_i64() == Some(*id)));
    for m in list {
        let (Some(id), Some(ip), Some(key)) = (m["id"].as_i64(), m["ip"].as_str().and_then(|s| s.parse().ok()),
            m["public_key"].as_str().and_then(|k| key32(k).ok())) else { continue };
        if id == me { continue; }
        let peer = map.entry(id).or_insert_with(|| Arc::new(Peer { id, ip,
            tunn: Mutex::new(Tunn::new(secret.clone(), PublicKey::from(key), None, Some(25), id as u32, None).expect("valid keys")),
            ep: Mutex::new(None), direct: Mutex::new(None), relayed: Mutex::new(None) }));
        let fresh = peer.direct.lock().unwrap().is_some_and(|t| t.elapsed() < Duration::from_secs(10));
        if !fresh && !force_relay { *peer.ep.lock().unwrap() = m["endpoint"].as_str().and_then(|e| e.parse().ok()); }
    }
}

fn echo_reply(p: &[u8]) -> Option<Vec<u8>> {
    if p.len() < 20 { return None; }
    let h = (p[0] & 15) as usize * 4;
    if p[9] != 1 || p.len() < h + 8 || p[h] != 8 { return None; }
    let mut r = p.to_vec();
    r[12..16].copy_from_slice(&p[16..20]);
    r[16..20].copy_from_slice(&p[12..16]);
    r[h] = 0;
    let sum = u16::from_be_bytes([p[h + 2], p[h + 3]]) as u32 + 0x0800;
    r[h + 2..h + 4].copy_from_slice(&(((sum & 0xffff) + (sum >> 16)) as u16).to_be_bytes());
    Some(r)
}

// `echo` runs without an adapter and answers pings itself: a second "device" for testing on one PC.
fn run(echo: bool) -> R<()> {
    let s: Value = serde_json::from_slice(&fs::read(dir().join("session.json")).map_err(|_| "no session: create or join a network first")?)?;
    let bad = "session.json is damaged";
    let (me, token, my_ip, net) = (s["member_id"].as_i64().ok_or(bad)?, s["token"].as_str().ok_or(bad)?.to_string(),
        s["ip"].as_str().ok_or(bad)?.parse::<Ipv4Addr>()?, s["network_id"].as_str().ok_or(bad)?.to_string());
    let secret = secret()?;
    let relay: SocketAddr = std::env::var("NEXLAN_RELAY").unwrap_or_else(|_| "127.0.0.1:3478".into()).to_socket_addrs()?.next().ok_or("bad relay address")?;
    let port: u16 = std::env::var("NEXLAN_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(51820);
    let force_relay = std::env::var("NEXLAN_FORCE_RELAY").is_ok();
    let server = server()?;

    let udp = Arc::new(UdpSocket::bind(("0.0.0.0", port))?);
    udp.set_read_timeout(Some(Duration::from_millis(500)))?;
    let peers: Peers = Arc::default();
    let stop = Arc::new(AtomicBool::new(false));
    let mut threads = Vec::new();

    let tun = if echo { None } else {
        let dll = std::env::current_exe()?.with_file_name("wintun.dll");
        let lib = unsafe { wintun::load_from_path(&dll) }?;
        let adapter = wintun::Adapter::create(&lib, NAME, NAME, None).map_err(|e| format!("cannot create adapter (run as Administrator): {e}"))?;
        netsh(&["set", "address", &format!("name={NAME}"), "source=static", &format!("address={my_ip}"), "mask=255.255.255.0"])?;
        netsh(&["set", "subinterface", NAME, "mtu=1420", "store=active"])?;
        let session = Arc::new(adapter.start_session(wintun::MAX_RING_CAPACITY)?);
        Some((adapter, session))
    };

    // Ask the server who is in the network (and where it saw them) every 5 seconds.
    { let (peers, stop, secret) = (peers.clone(), stop.clone(), secret.clone());
      threads.push(thread::spawn(move || {
        while !stop.load(Relaxed) {
            let reply = ureq::get(&format!("{server}/networks/{net}/members")).set("authorization", &format!("Bearer {token}")).call();
            match reply.map_err(|e| e.to_string()).and_then(|r| r.into_json::<Value>().map_err(|e| e.to_string())) {
                Ok(v) => update(&peers, &v, me, &secret, force_relay),
                Err(e) => println!("Cannot reach the server: {e}"),
            }
            for _ in 0..20 { if stop.load(Relaxed) { break; } thread::sleep(Duration::from_millis(250)); }
        }
    })); }
    let token: String = s["token"].as_str().ok_or(bad)?.to_string();

    // Windows -> encrypt -> peers
    if let Some((_, session)) = &tun {
        let (session, peers, udp) = (session.clone(), peers.clone(), udp.clone());
        threads.push(thread::spawn(move || {
            let mut out = vec![0u8; 65600];
            while let Ok(packet) = session.receive_blocking() {
                let p = packet.bytes();
                if p.len() < 20 || p[0] >> 4 != 4 { continue; }
                let dst = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
                let all = dst.is_broadcast() || dst.is_multicast() || dst.octets()[3] == 255; // LAN game discovery
                for peer in peers.read().unwrap().values() {
                    if !(all || peer.ip == dst) { continue; }
                    let r = peer.tunn.lock().unwrap().encapsulate(p, &mut out);
                    if let TunnResult::WriteToNetwork(d) = r { send(&udp, relay, peer, d); }
                }
            }
        }));
    }

    // network -> decrypt -> Windows
    { let (peers, udp, stop, session) = (peers.clone(), udp.clone(), stop.clone(), tun.as_ref().map(|t| t.1.clone()));
      threads.push(thread::spawn(move || {
        let (mut buf, mut out, mut enc) = (vec![0u8; 65600], vec![0u8; 65600], vec![0u8; 65600]);
        while !stop.load(Relaxed) {
            let Ok((n, from)) = udp.recv_from(&mut buf) else { continue };
            let (peer, data, relayed): (Option<Arc<Peer>>, &[u8], bool) = if from == relay {
                match buf[..n].first() {
                    Some(b'F') if n > 9 => (peers.read().unwrap().get(&i64::from_be_bytes(buf[1..9].try_into().unwrap())).cloned(), &buf[9..n], true),
                    Some(b'R') => { println!("The server sees this PC at {}", String::from_utf8_lossy(&buf[1..n])); continue; }
                    _ => continue,
                }
            } else {
                (peers.read().unwrap().values().find(|p| *p.ep.lock().unwrap() == Some(from)).cloned(), &buf[..n], false)
            };
            let Some(peer) = peer else { continue };
            let mut input = data;
            loop {
                let r = peer.tunn.lock().unwrap().decapsulate(Some(from.ip()), input, &mut out);
                if !matches!(r, TunnResult::Err(_)) { // only authenticated packets count as proof of a path
                    if relayed { *peer.relayed.lock().unwrap() = Some(Instant::now()); }
                    else { *peer.direct.lock().unwrap() = Some(Instant::now()); *peer.ep.lock().unwrap() = Some(from); }
                }
                match r {
                    TunnResult::WriteToNetwork(d) => { send(&udp, relay, &peer, d); input = &[]; continue; }
                    // Accept only packets the peer sent from its own virtual address.
                    TunnResult::WriteToTunnelV4(d, src) if src == peer.ip => {
                        if let Some(session) = &session {
                            if let Ok(mut packet) = session.allocate_send_packet(d.len() as u16) { packet.bytes_mut().copy_from_slice(d); session.send_packet(packet); }
                        } else if let Some(reply) = echo_reply(d) {
                            let w = peer.tunn.lock().unwrap().encapsulate(&reply, &mut enc);
                            if let TunnResult::WriteToNetwork(d) = w { send(&udp, relay, &peer, d); println!("Answered a ping"); }
                        }
                    }
                    _ => {}
                }
                break;
            }
        }
    })); }

    let (tx, rx) = mpsc::channel();
    ctrlc::set_handler(move || { let _ = tx.send(()); })?;
    println!("Running as {my_ip}. Press Ctrl+C to stop.");
    let mut out = [0u8; 2048];
    let mut tick = 0u32;
    while rx.recv_timeout(Duration::from_millis(250)).is_err() {
        if tick % 40 == 0 { let _ = udp.send_to(format!("R{token}").as_bytes(), relay); } // register and keep the NAT open
        for peer in peers.read().unwrap().values() {
            let r = peer.tunn.lock().unwrap().update_timers(&mut out);
            if let TunnResult::WriteToNetwork(d) = r { send(&udp, relay, peer, d); }
        }
        if tick % 4 == 0 {
            let status: Vec<Value> = peers.read().unwrap().values().map(|p| {
                let direct = p.direct.lock().unwrap().is_some_and(|t| t.elapsed() < Duration::from_secs(10));
                let relayed = p.relayed.lock().unwrap().is_some_and(|t| t.elapsed() < Duration::from_secs(30));
                json!({ "id": p.id, "mode": (if direct { "direct" } else if relayed { "relay" } else { "none" }) })
            }).collect();
            let _ = fs::write(dir().join("status.json"), Value::Array(status).to_string());
        }
        tick += 1;
    }
    stop.store(true, Relaxed);
    if let Some((_, session)) = &tun { session.shutdown()?; }
    for t in threads { let _ = t.join(); }
    let _ = fs::remove_file(dir().join("status.json"));
    Ok(())
}
