import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { invoke } from "@tauri-apps/api/core";
import { LayoutDashboard, Network, Gamepad2, Users, Activity, Settings, Info } from "lucide-react";
import "./index.css";

type Status = { service: boolean; virtualIp: string | null };
const pages = [["Dashboard", LayoutDashboard], ["My Networks", Network], ["Gaming", Gamepad2], ["Players", Users],
  ["Connection Diagnostics", Activity], ["Settings", Settings], ["About", Info]] as const;

function App() {
  const [page, setPage] = useState<string>("Dashboard");
  const [status, setStatus] = useState<Status | null>(null);
  const [error, setError] = useState("");
  const refresh = () => invoke<Status>("engine_status")
    .then(s => { setStatus(s); setError(""); })
    .catch(e => { setStatus(null); setError(String(e)); });
  useEffect(() => { refresh(); }, []);
  const off = "rounded-lg px-4 py-2 bg-accent disabled:opacity-40";
  return (
    <div className="flex h-screen">
      <nav className="w-60 bg-panel p-3 space-y-1">
        <h1 className="text-xl font-semibold p-3">Nexlan</h1>
        {pages.map(([name, Icon]) => (
          <button key={name} onClick={() => setPage(name)} aria-current={page === name}
            className={`flex w-full gap-3 items-center rounded-lg p-3 text-sm transition-colors ${page === name ? "bg-accent" : "text-muted hover:text-ink"}`}>
            <Icon size={18} />{name}
          </button>
        ))}
      </nav>
      <main className="flex-1 p-8 overflow-auto space-y-6">
        <h2 className="text-2xl font-semibold">{page}</h2>
        {page === "Dashboard" ? (<>
          <section className="rounded-2xl bg-panel p-8">
            <p className="text-muted">Your virtual IP</p>
            <p className="text-4xl font-semibold my-2 tabular-nums">{status?.virtualIp ?? "Not assigned"}</p>
            <p className="text-muted">{status?.virtualIp ? "Adapter is up. It carries no traffic yet." : "Adapter is off. Start nexlan-adapter as Administrator, then press Refresh."}</p>
            {error && <p role="alert">Could not read status: {error}</p>}
          </section>
          <div className="flex gap-3">
            <button className={off} disabled>Create network</button>
            <button className={off} disabled>Join network</button>
            <button className={off} disabled>Disconnect</button>
            <button className="rounded-lg px-4 py-2 border border-muted" onClick={refresh}>Refresh</button>
          </div>
          <p className="text-muted">No network yet. Creating and joining are built in Milestone 4.</p>
        </>) : <p className="text-muted">This page is not built yet.</p>}
      </main>
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
