use argon2::{password_hash::SaltString, Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::{extract::{ConnectInfo, Path, State}, http::{HeaderMap, StatusCode}, routing::{delete, post}, Json, Router};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rusqlite::{params, Connection};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, net::{IpAddr, SocketAddr}, sync::{Arc, Mutex}, time::Instant};

struct App { db: Mutex<Connection>, fails: Mutex<HashMap<IpAddr, (u32, Instant)>> }
type S = State<Arc<App>>;
type Out = Result<Json<Value>, (StatusCode, &'static str)>;

#[derive(Deserialize)] struct Create { name: String, password: String, max: i64, device: String, public_key: String }
#[derive(Deserialize)] struct Join { password: String, device: String, public_key: String }

fn oops<E>(_: E) -> (StatusCode, &'static str) { (StatusCode::INTERNAL_SERVER_ERROR, "server error") }
fn random<const N: usize>() -> [u8; N] { let mut b = [0; N]; getrandom::getrandom(&mut b).expect("no randomness"); b }
fn digest(t: &str) -> String { B64.encode(Sha256::digest(t.as_bytes())) }

fn check(device: &str, key: &str, password: &str) -> Result<(), (StatusCode, &'static str)> {
    let ok = (1..=40).contains(&device.len()) && (8..=128).contains(&password.len())
        && B64.decode(key).is_ok_and(|k| k.len() == 32);
    if ok { Ok(()) } else { Err((StatusCode::BAD_REQUEST, "check device name, public key and password (8+ characters)")) }
}

// Adds a member if there is room; returns its secret token once.
fn add(db: &Connection, net: &str, device: &str, key: &str, owner: bool) -> Out {
    let (count, max): (i64, i64) = db.query_row(
        "SELECT (SELECT COUNT(*) FROM members WHERE net=?1), max FROM networks WHERE id=?1",
        [net], |r| Ok((r.get(0)?, r.get(1)?))).map_err(oops)?;
    if count >= max { return Err((StatusCode::CONFLICT, "network is full")); }
    let token = B64.encode(random::<32>());
    db.execute("INSERT INTO members (net, device, key, token, owner) VALUES (?1,?2,?3,?4,?5)",
        params![net, device, key, digest(&token), owner])
        .map_err(|_| (StatusCode::CONFLICT, "this device is already a member"))?;
    Ok(Json(json!({ "network_id": net, "member_id": db.last_insert_rowid(), "token": token })))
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
        token TEXT, owner INTEGER, UNIQUE(net, key));")?;
    let app = Arc::new(App { db: Mutex::new(db), fails: Mutex::default() });
    let router = Router::new().route("/networks", post(create))
        .route("/networks/:id/join", post(join))
        .route("/networks/:id/members/:member", delete(remove)).with_state(app);
    // Localhost only until TLS is added.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
    println!("Coordinator on http://127.0.0.1:8080");
    axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}
