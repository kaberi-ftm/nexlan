# Nexlan (working name): architecture

## Processes
    UI (Tauri 2 + React) --named pipe--> nexlan-service (Rust, Windows service)
                                           |-- Wintun adapter
                                           |-- boringtun (WireGuard), one UDP socket
    nexlan-service --HTTPS/WSS--> coordinator (axum + PostgreSQL)
    peer <== direct UDP ==> peer, or via relay

Only the service runs elevated; the UI never does.

## Decisions
- **Wintun + boringtun**, not WireGuardNT: hole punching and relay fallback need control of the UDP socket.
- **Broadcast/multicast replication**: WireGuard is layer 3, so the service must copy these packets to each peer for LAN game discovery. Games needing raw layer 2 will not work.
- **NAT traversal**: STUN from the tunnel socket, simultaneous hole punching, relay when that fails (symmetric NAT, blocked UDP). A TCP/443 relay covers UDP blocking.
- **Relay** forwards already-encrypted packets and cannot read them.
- **Keys**: generated on device, private key protected with DPAPI. Network passwords hashed with Argon2id on the coordinator, rate limited, never logged.
- **Trust limit**: the coordinator hands out public keys, so a compromised one could add a peer. Key fingerprints and owner-signed membership address this (Milestone 8).

## Folders (later ones are added in their milestone)
    src/            UI                         (M1)
    src-tauri/      desktop shell              (M1)
    crates/adapter  Wintun, IP setup           (M2)
    crates/engine   tunnels, peers, NAT        (M3, M7)
    crates/service  Windows service, IPC, logs (M2-M3)
    crates/proto    shared messages            (M3)
    server/         coordinator, relay         (M4, M7)
    installer/      service + driver setup     (M9)

## Roadmap, each with its pass test
1. UI shell: app opens on Windows, navigation works.
2. Adapter: appears in `ipconfig` with its address, removed on exit.
3. Tunnel: two PCs ping over WireGuard with manual keys.
4. Create/join: wrong password rejected.
5. Peers and IPs: a third PC appears with a unique address.
6. Gaming: real ping, copy IP, a LAN game finds its host.
7. NAT/relay: works across two different ISPs and mobile data.
8. Security and diagnostics: removed member loses access.
9. Installer: clean install and uninstall on a fresh Windows VM.

## You will need
Two Windows PCs for testing, `wintun.dll` from wintun.net, and from M4 a server with a public IP and a domain for TLS.
