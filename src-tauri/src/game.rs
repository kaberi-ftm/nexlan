use serde::{Deserialize, Serialize};
use std::{fs, net::Ipv4Addr, path::Path, process::Command};
#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[derive(Serialize)]
pub struct Ping { pub avg_ms: Option<u32>, pub lost: u32, pub sent: u32 }

#[derive(Serialize, Deserialize)]
pub struct Profile { pub name: String, pub game: String, pub port: String, pub note: String }

// Reads the "time=12ms" part of each reply line. Works on translated Windows, since only "TTL=" and "ms" are matched.
pub fn parse(out: &str) -> Vec<u32> {
    out.lines().filter(|l| l.contains("TTL=")).filter_map(|l| {
        let token = l.split_whitespace().find(|t| t.ends_with("ms"))?;
        token.trim_end_matches("ms").rsplit(|c: char| c == '=' || c == '<').next()?.parse().ok()
    }).collect()
}

pub fn ping(my_ip: &str, target: &str) -> Result<Ping, String> {
    let target: Ipv4Addr = target.parse().map_err(|_| "not an IPv4 address")?;
    let me: Ipv4Addr = my_ip.parse().map_err(|_| "not in a network")?;
    if target.octets()[..3] != me.octets()[..3] { return Err("you can only ping players in your network".into()); }
    let mut cmd = Command::new("ping");
    cmd.args(["-n", "3", "-w", "1000", &target.to_string()]);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);
    let out = cmd.output().map_err(|e| e.to_string())?;
    let times = parse(&String::from_utf8_lossy(&out.stdout));
    let avg = (!times.is_empty()).then(|| times.iter().sum::<u32>() / times.len() as u32);
    Ok(Ping { avg_ms: avg, lost: 3u32.saturating_sub(times.len() as u32), sent: 3 })
}

pub fn profiles(dir: &Path) -> Vec<Profile> {
    fs::read(dir.join("profiles.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn save_profiles(dir: &Path, list: Vec<Profile>) -> Result<(), String> {
    if list.len() > 50 || list.iter().any(|p| p.name.len() > 60 || p.game.len() > 60 || p.port.len() > 40 || p.note.len() > 300) {
        return Err("a profile is too long".into());
    }
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    fs::write(dir.join("profiles.json"), serde_json::to_vec(&list).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}
