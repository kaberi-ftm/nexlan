use std::{error::Error, net::Ipv4Addr, process::Command, sync::mpsc, thread, time::Duration};

const NAME: &str = "Nexlan";

fn main() -> Result<(), Box<dyn Error>> {
    // The address is an argument for now; the coordinator assigns it in Milestone 5.
    let ip: Ipv4Addr = std::env::args().nth(1).ok_or("usage: nexlan-adapter <ipv4>")?.parse()?;

    // Load only from the program's own folder, so a planted DLL elsewhere is ignored.
    let dll = std::env::current_exe()?.with_file_name("wintun.dll");
    let wintun = unsafe { wintun::load_from_path(&dll) }
        .map_err(|e| format!("cannot load {}: {e}", dll.display()))?;
    let _adapter = wintun::Adapter::create(&wintun, NAME, NAME, None)
        .map_err(|e| format!("cannot create adapter (run as Administrator): {e}"))?;

    set_address(ip)?;

    let (tx, rx) = mpsc::channel();
    ctrlc::set_handler(move || { let _ = tx.send(()); })?;
    println!("Adapter {NAME} is up at {ip}/24. Press Ctrl+C to remove it.");
    rx.recv()?;
    println!("Removing adapter.");
    Ok(()) // dropping the adapter removes it
}

// Windows can take a moment to register a new adapter, so retry.
fn set_address(ip: Ipv4Addr) -> Result<(), Box<dyn Error>> {
    for _ in 0..10 {
        let status = Command::new("netsh")
            .args(["interface", "ipv4", "set", "address", &format!("name={NAME}"),
                   "source=static", &format!("address={ip}"), "mask=255.255.255.0"])
            .status()?;
        if status.success() { return Ok(()); }
        thread::sleep(Duration::from_millis(500));
    }
    Err("could not assign the address".into())
}
