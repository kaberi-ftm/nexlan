#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
use std::{net::Ipv4Addr, os::windows::process::CommandExt, process::Command};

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
        .invoke_handler(tauri::generate_handler![engine_status])
        .run(tauri::generate_context!())
        .expect("failed to start Nexlan");
}
