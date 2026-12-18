use argon2::{password_hash::SaltString, Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::{extract::{ConnectInfo, Path, State}, http::{HeaderMap, StatusCode}, routing::{delete, get, post}, Json, Router};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rusqlite::{params, Connection};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{time::{SystemTime, UNIX_EPOCH}, collections::HashMap, net::{IpAddr, SocketAddr}, sync::{Arc, Mutex}, time::Instant};

struct App { db: Mutex<Connection>, endpoints: Mutex<HashMap<i64, SocketAddr>>, fails: Mutex<HashMap<IpAddr, (u32, Instant)>> }
type S = State<Arc<App>>;
type Out = Result<Json<Value>, (StatusCode, &'static str)>;

#[derive(Deserialize)] struct Create { name: String, password: String, max: i64, device: String, public_key: String }
#[derive(Deserialize)] struct Join { password: String, device: String, public_key: String }

fn oops<E>(_: E) -> (StatusCode, &'static str) { (StatusCode::INTERNAL_SERVER_ERROR, "server error") }
fn random<const N: usize>() -> [u8; N] { let mut b = [0; N]; getrandom::getrandom(&mut b).expect("no randomness"); b }
fn now() -> i64 { SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64) }
fn digest(t: &str) -> String { B64.encode(Sha256::digest(t.as_bytes())) }

fn check(device: &str, key: &str, password: &str) -> Result<(), (StatusCode, &'static str)> {
    let ok = (1..=40).contains(&device.len()) && (8..=128).contains(&password.len())
        && B64.decode(key).is_ok_and(|k| k.len() == 32);
    if ok { Ok(()) } else { Err((StatusCode::BAD_REQUEST, "check device name, public key and password (8+ characters)")) }
}

// Adds a member if there is room; returns its secret token once.
fn add(db: &Connection, net: &str, device: &str, key: &str, owner: bool) -> Out {
    let (count, max, name): (i64, i64, String) = db.query_row(
        "SELECT (SELECT COUNT(*) FROM members WHERE net=?1), max, name FROM networks WHERE id=?1",
        [net], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(oops)?;
    if count >= max { return Err((StatusCode::CONFLICT, "network is full")); }
    let used: Vec<String> = db.prepare("SELECT ip FROM members WHERE net=?1").map_err(oops)?
        .query_map([net], |r| r.get(0)).map_err(oops)?.filter_map(Result::ok).collect();
    let ip = (1..=254).map(|n| format!("10.77.0.{n}")).find(|c| !used.contains(c)).ok_or((StatusCode::CONFLICT, "no free address"))?;
    let token = B64.encode(random::<32>());
    db.execute("INSERT INTO members (net, device, key, token, owner, ip, seen) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![net, device, key, digest(&token), owner, ip, now()])
        .map_err(|_| (StatusCode::CONFLICT, "this device is already a member"))?;
    Ok(Json(json!({ "network_id": net, "name": name, "ip": ip, "member_id": db.last_insert_rowid(), "token": token })))
}

async fn create(State(app): S, Json(q): Json<Create>) -> Out {
    check(&q.device, &q.public_key, &q.password)?;
    if !(1..=40).contains(&q.name.len()) || !(2..=254).contains(&q.max) {
        return Err((StatusCode::BAD_REQUEST, "name must be 1-40 characters, max 2-254"));
    }
    let password = q.password.clone();
    let hash = tokio::task::spawn_blocking(move || {
        let salt = SaltString::encode_b64(&random::<16>())?;
        Argon2::default().hash_password(password.as_bytes(), &salt).map(|h| h.to_string())
    }).await.map_err(oops)?.map_err(oops)?;
    let id: String = random::<8>().iter().map(|b| b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789"[(b % 32) as usize] as char).collect();
    let db = app.db.lock().map_err(oops)?;
    db.execute("INSERT INTO networks VALUES (?1,?2,?3,?4)", params![id, q.name, hash, q.max]).map_err(oops)?;
    add(&db, &id, &q.device, &q.public_key, true)
}

async fn join(State(app): S, ConnectInfo(from): ConnectInfo<SocketAddr>, Path(id): Path<String>, Json(q): Json<Join>) -> Out {
    check(&q.device, &q.public_key, &q.password)?;
    {
        let mut fails = app.fails.lock().map_err(oops)?;
        fails.retain(|_, v| v.1.elapsed().as_secs() < 60);
        if fails.get(&from.ip()).is_some_and(|v| v.0 >= 5) {
            return Err((StatusCode::TOO_MANY_REQUESTS, "too many attempts, wait a minute"));
        }
    }
    let hash: Option<String> = app.db.lock().map_err(oops)?
        .query_row("SELECT password FROM networks WHERE id=?1", [&id], |r| r.get(0)).ok();
    let password = q.password.clone();
    let valid = tokio::task::spawn_blocking(move || hash.is_some_and(|h| PasswordHash::new(&h)
        .is_ok_and(|p| Argon2::default().verify_password(password.as_bytes(), &p).is_ok()))).await.map_err(oops)?;
    if !valid {
        let mut fails = app.fails.lock().map_err(oops)?;
        let entry = fails.entry(from.ip()).or_insert((0, Instant::now()));
        *entry = (entry.0 + 1, Instant::now());
        return Err((StatusCode::UNAUTHORIZED, "wrong network ID or password"));
    }
    let db = app.db.lock().map_err(oops)?;
    add(&db, &id, &q.device, &q.public_key, false)
}

// Members poll this; polling also counts as their heartbeat for the online status.
// UDP side. "R"+token: register and learn your public address. "F"+member id+data: relay encrypted packets.
// The relay sees only WireGuard ciphertext and forwards between members of the same network.
async fn relay(app: Arc<App>, sock: Arc<tokio::net::UdpSocket>) {
    let mut buf = vec![0u8; 2048];
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf).await else { continue };
        let pkt = &buf[..n];
        match pkt.first() {
            Some(b'R') => {
                let Ok(token) = std::str::from_utf8(&pkt[1..]) else { continue };
                let id: Option<i64> = app.db.lock().ok().and_then(|db| db.query_row("SELECT id FROM members WHERE token=?1", [digest(token)], |r| r.get(0)).ok());
                if let Some(id) = id {
                    app.endpoints.lock().unwrap().insert(id, from);
                    let _ = sock.send_to(format!("R{from}").as_bytes(), from).await;
                }
            }
            Some(b'F') if n > 9 => {
                let dest = i64::from_be_bytes(pkt[1..9].try_into().unwrap());
                let (src, to) = { let e = app.endpoints.lock().unwrap(); (e.iter().find(|(_, a)| **a == from).map(|(i, _)| *i), e.get(&dest).copied()) };
                let (Some(src), Some(to)) = (src, to) else { continue };
                let same = app.db.lock().ok().and_then(|db| db.query_row("SELECT COUNT(*) FROM members a JOIN members b ON a.net=b.net WHERE a.id=?1 AND b.id=?2",
                    [src, dest], |r| r.get::<_, i64>(0)).ok()) == Some(1);
                if !same { continue; }
                let mut out = vec![b'F']; out.extend(src.to_be_bytes()); out.extend(&pkt[9..]);
                let _ = sock.send_to(&out, to).await;
            }
            _ => {}
        }
    }
}

async fn members(State(app): S, Path(id): Path<String>, headers: HeaderMap) -> Out {
    let token = headers.get("authorization").and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ")).ok_or((StatusCode::UNAUTHORIZED, "missing token"))?;
    let db = app.db.lock().map_err(oops)?;
    let me: i64 = db.query_row("SELECT id FROM members WHERE net=?1 AND token=?2", params![id, digest(token)], |r| r.get(0))
        .map_err(|_| (StatusCode::UNAUTHORIZED, "not a member"))?;
    db.execute("UPDATE members SET seen=?1 WHERE id=?2", params![now(), me]).map_err(oops)?;
    let eps = app.endpoints.lock().map_err(oops)?.clone();
    let mut st = db.prepare("SELECT id, device, ip, key, owner, seen FROM members WHERE net=?1 ORDER BY id").map_err(oops)?;
    let rows: Vec<Value> = st.query_map([&id], |r| Ok(json!({ "id": r.get::<_, i64>(0)?, "device": r.get::<_, String>(1)?,
        "ip": r.get::<_, String>(2)?, "public_key": r.get::<_, String>(3)?, "owner": r.get::<_, bool>(4)?,
        "online": now() - r.get::<_, i64>(5)? < 30, "endpoint": eps.get(&r.get::<_, i64>(0)?).map(|a| a.to_string()) }))).map_err(oops)?.filter_map(Result::ok).collect();
    Ok(Json(json!({ "members": rows })))
}

// A member can leave; the owner can remove anyone. The owner leaving closes the network.
async fn remove(State(app): S, Path((id, member)): Path<(String, i64)>, headers: HeaderMap) -> Out {
    let token = headers.get("authorization").and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ")).ok_or((StatusCode::UNAUTHORIZED, "missing token"))?;
    let db = app.db.lock().map_err(oops)?;
    let (me, owner): (i64, bool) = db.query_row("SELECT id, owner FROM members WHERE net=?1 AND token=?2",
        params![id, digest(token)], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(|_| (StatusCode::UNAUTHORIZED, "not a member"))?;
    if me != member && !owner { return Err((StatusCode::FORBIDDEN, "only the owner can remove others")); }
    if me == member && owner {
        db.execute("DELETE FROM members WHERE net=?1", [&id]).map_err(oops)?;
        db.execute("DELETE FROM networks WHERE id=?1", [&id]).map_err(oops)?;
    } else {
        db.execute("DELETE FROM members WHERE net=?1 AND id=?2", params![id, member]).map_err(oops)?;
    }
    Ok(Json(json!({ "removed": member })))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let db = Connection::open("nexlan.db")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS networks (id TEXT PRIMARY KEY, name TEXT, password TEXT, max INTEGER);
        CREATE TABLE IF NOT EXISTS members (id INTEGER PRIMARY KEY AUTOINCREMENT, net TEXT, device TEXT, key TEXT,
        token TEXT, owner INTEGER, ip TEXT, seen INTEGER, UNIQUE(net, key));")?;
    let app = Arc::new(App { db: Mutex::new(db), endpoints: Mutex::default(), fails: Mutex::default() });
    let router = Router::new().route("/networks", post(create))
        .route("/networks/:id/members", get(members))
        .route("/networks/:id/join", post(join))
        .route("/networks/:id/members/:member", delete(remove)).with_state(app.clone());
    let udp = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:3478").await?);
    tokio::spawn(relay(app.clone(), udp));
    // Localhost only until TLS and deployment (Milestone 9).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
    println!("Coordinator on http://127.0.0.1:8080");
    axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}
