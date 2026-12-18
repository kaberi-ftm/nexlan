import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

type Session = { network_id: string; name: string; ip: string };
const input = "w-full rounded-lg bg-bg border border-muted px-3 py-2";
const button = "rounded-lg px-4 py-2 bg-accent disabled:opacity-40";

export function Network() {
  const [session, setSession] = useState<Session | null>(null);
  const [f, setF] = useState({ name: "", password: "", max: "8", id: "", joinPassword: "" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const run = async (command: string, args?: Record<string, unknown>) => {
    setBusy(true); setError("");
    try {
      await invoke(command, args);
      setSession(await invoke<Session | null>("session"));
      setF(v => ({ ...v, password: "", joinPassword: "" }));
    } catch (e) { setError(String(e)); }
    setBusy(false);
  };
  useEffect(() => { run("session"); }, []);
  const field = (key: keyof typeof f, label: string, type = "text") => (
    <label className="block text-sm text-muted">{label}
      <input className={input} type={type} value={f[key]} onChange={e => setF({ ...f, [key]: e.target.value })} />
    </label>
  );
  return (
    <div className="space-y-3">
      {error && <p role="alert">{error}</p>}
      {session ? (
        <section className="rounded-2xl bg-panel p-6 space-y-3">
          <p className="text-xl">{session.name}</p>
          <p className="text-muted">Network ID: <span className="select-all text-ink">{session.network_id}</span></p>
          <p className="text-muted">Your virtual IP: <span className="text-ink">{session.ip}</span>{" "}
            <button className="underline" onClick={() => navigator.clipboard.writeText(session.ip)}>Copy IP</button></p>
          <button className={button} disabled={busy} onClick={() => run("leave_network")}>Leave network</button>
        </section>
      ) : (
        <div className="grid grid-cols-2 gap-4">
          <section className="rounded-2xl bg-panel p-6 space-y-3">
            {field("name", "Network name")}{field("password", "Password (8 or more characters)", "password")}{field("max", "Maximum participants", "number")}
            <button className={button} disabled={busy} onClick={() => run("create_network", { name: f.name, password: f.password, max: Number(f.max) || 0 })}>Create network</button>
          </section>
          <section className="rounded-2xl bg-panel p-6 space-y-3">
            {field("id", "Network ID")}{field("joinPassword", "Password", "password")}
            <button className={button} disabled={busy} onClick={() => run("join_network", { id: f.id, password: f.joinPassword })}>Join network</button>
          </section>
        </div>
      )}
    </div>
  );
}
