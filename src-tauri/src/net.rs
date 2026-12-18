use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use std::{fs, path::Path};
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct Session { pub network_id: String, pub name: String, pub member_id: i64, pub token: String, #[serde(default)] pub ip: String }

fn server() -> Result<String, String> {
    let url = std::env::var("NEXLAN_SERVER").unwrap_or_else(|_| "http://127.0.0.1:8080".into());
    // Plain HTTP is allowed only to this PC.
    if url.starts_with("https://") || url.starts_with("http://127.0.0.1:") { Ok(url) }
    else { Err("the server address must use https".into()) }
}

fn public_key(dir: &Path) -> Result<String, String> {
    let file = dir.join("device.key");
    let bytes: [u8; 32] = match fs::read(&file) {
        Ok(b) => b.try_into().map_err(|_| "device.key is damaged")?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut b = [0u8; 32];
            getrandom::getrandom(&mut b).map_err(|e| e.to_string())?;
            fs::create_dir_all(dir).and_then(|_| fs::write(&file, b)).map_err(|e| e.to_string())?;
            b
        }
        Err(e) => return Err(e.to_string()),
    };
    Ok(B64.encode(PublicKey::from(&StaticSecret::from(bytes)).as_bytes()))
}

fn explain(e: ureq::Error) -> String {
    match e {
        ureq::Error::Status(_, r) => r.into_string().unwrap_or_else(|_| "request refused".into()),
        _ => "cannot reach the server. Is it running?".into(),
    }
}

pub fn load(dir: &Path) -> Option<Session> {
    serde_json::from_slice(&fs::read(dir.join("session.json")).ok()?).ok()
}

fn enter(dir: &Path, path: &str, mut body: Value) -> Result<Session, String> {
    if load(dir).is_some() { return Err("leave the current network first".into()); }
    body["public_key"] = public_key(dir)?.into();
    body["device"] = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "PC".into()).chars().take(40).collect::<String>().into();
    let session: Session = ureq::post(&format!("{}{path}", server()?)).send_json(body).map_err(explain)?
        .into_json().map_err(|e| e.to_string())?;
    fs::write(dir.join("session.json"), serde_json::to_vec(&session).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    Ok(session)
}

pub fn create(dir: &Path, name: &str, password: &str, max: u32) -> Result<Session, String> {
    enter(dir, "/networks", json!({ "name": name, "password": password, "max": max }))
}

pub fn join(dir: &Path, id: &str, password: &str) -> Result<Session, String> {
    let id = id.trim().to_ascii_uppercase();
    if id.len() != 8 || !id.chars().all(|c| c.is_ascii_alphanumeric()) { return Err("a network ID has 8 letters or digits".into()); }
    enter(dir, &format!("/networks/{id}/join"), json!({ "password": password }))
}

pub fn members(dir: &Path) -> Result<Value, String> {
    let s = load(dir).ok_or("not in a network")?;
    match ureq::get(&format!("{}/networks/{}/members", server()?, s.network_id))
        .set("authorization", &format!("Bearer {}", s.token)).call() {
        Ok(r) => r.into_json().map_err(|e| e.to_string()),
        Err(ureq::Error::Status(401, _)) => {
            let _ = fs::remove_file(dir.join("session.json"));
            Err("you are no longer a member of this network".into())
        }
        Err(e) => Err(explain(e)),
    }
}

pub fn remove(dir: &Path, member: i64) -> Result<(), String> {
    let s = load(dir).ok_or("not in a network")?;
    ureq::delete(&format!("{}/networks/{}/members/{member}", server()?, s.network_id))
        .set("authorization", &format!("Bearer {}", s.token)).call().map(|_| ()).map_err(explain)
}

pub fn leave(dir: &Path) -> Result<(), String> {
    let s = load(dir).ok_or("not in a network")?;
    match ureq::delete(&format!("{}/networks/{}/members/{}", server()?, s.network_id, s.member_id))
        .set("authorization", &format!("Bearer {}", s.token)).call() {
        Ok(_) | Err(ureq::Error::Status(401, _)) => {} // 401: already removed or network closed
        Err(e) => return Err(explain(e)),
    }
    fs::remove_file(dir.join("session.json")).map_err(|e| e.to_string())
}
