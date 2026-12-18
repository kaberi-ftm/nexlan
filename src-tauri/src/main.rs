#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
use std::{net::Ipv4Addr, os::windows::process::CommandExt, process::Command};

mod game;
mod net;
use tauri::{AppHandle, Manager};

fn dir(app: &AppHandle) -> Result<std::path::PathBuf, String> { app.path().app_data_dir().map_err(|e| e.to_string()) }

#[tauri::command(async)]
fn session(app: AppHandle) -> Result<Option<net::Session>, String> { Ok(net::load(&dir(&app)?)) }
#[tauri::command(async)]
fn create_network(app: AppHandle, name: String, password: String, max: u32) -> Result<net::Session, String> { net::create(&dir(&app)?, &name, &password, max) }
#[tauri::command(async)]
fn join_network(app: AppHandle, id: String, password: String) -> Result<net::Session, String> { net::join(&dir(&app)?, &id, &password) }
#[tauri::command(async)]
fn members(app: AppHandle) -> Result<serde_json::Value, String> { net::members(&dir(&app)?) }
#[tauri::command(async)]
fn remove_member(app: AppHandle, member: i64) -> Result<(), String> { net::remove(&dir(&app)?, member) }
#[tauri::command(async)]
fn ping_player(app: AppHandle, ip: String) -> Result<game::Ping, String> {
    let me = net::load(&dir(&app)?).ok_or("not in a network")?;
    game::ping(&me.ip, &ip)
}
#[tauri::command(async)]
fn profiles(app: AppHandle) -> Result<Vec<game::Profile>, String> { Ok(game::profiles(&dir(&app)?)) }
#[tauri::command(async)]
fn save_profiles(app: AppHandle, list: Vec<game::Profile>) -> Result<(), String> { game::save_profiles(&dir(&app)?, list) }
#[tauri::command(async)]
fn connections(app: AppHandle) -> Result<serde_json::Value, String> {
    let file = dir(&app)?.join("status.json");
    // Written by the engine every second; an old file means the engine stopped.
    let fresh = std::fs::metadata(&file).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|e| e.as_secs() < 5);
    if !fresh { return Ok(serde_json::json!([])); }
    std::fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok()).ok_or_else(|| "unreadable status".to_string())
}
#[tauri::command(async)]
fn leave_network(app: AppHandle) -> Result<(), String> { net::leave(&dir(&app)?) }

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Status { service: bool, virtual_ip: Option<Ipv4Addr> }

// Reads the adapter's real address. Parses English-language Windows output.
fn adapter_ip() -> Option<Ipv4Addr> {
    let out = Command::new("netsh")
        .args(["interface", "ipv4", "show", "addresses", "name=Nexlan"])
        .creation_flags(0x0800_0000) // no console window
        .output().ok()?;
    String::from_utf8_lossy(&out.stdout).lines()
        .filter(|l| l.trim_start().starts_with("IP Address"))
        .find_map(|l| l.split_whitespace().last()?.parse().ok())
}

#[tauri::command]
fn engine_status() -> Status { Status { service: false, virtual_ip: adapter_ip() } }

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![engine_status, session, create_network, join_network, leave_network, members, remove_member, connections, ping_player, profiles, save_profiles])
        .run(tauri::generate_context!())
        .expect("failed to start Nexlan");
}
