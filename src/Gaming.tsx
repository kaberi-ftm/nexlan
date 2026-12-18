import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

type Member = { id: number; device: string; ip: string; online: boolean };
type Ping = { avg_ms: number | null; lost: number; sent: number };
type Profile = { name: string; game: string; port: string; note: string };
const box = "rounded-2xl bg-panel p-6 space-y-3";
const input = "rounded-lg bg-bg border border-muted px-3 py-2";

function quality(p: Ping) {
  if (p.avg_ms === null) return "No reply";
  const label = p.avg_ms < 50 ? "Excellent" : p.avg_ms < 100 ? "Good" : p.avg_ms < 150 ? "Fair" : "Poor";
  return `${p.avg_ms} ms, ${label}${p.lost ? `, ${p.lost} of ${p.sent} lost` : ""}`;
}

export function Gaming() {
  const [me, setMe] = useState<{ member_id: number; ip: string } | null>(null);
  const [list, setList] = useState<Member[]>([]);
  const [results, setResults] = useState<Record<number, string>>({});
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [form, setForm] = useState<Profile>({ name: "", game: "", port: "", note: "" });
  const [monitor, setMonitor] = useState(false);
  const [error, setError] = useState("");
  const latest = useRef({ list, me });
  latest.current = { list, me };

  const load = async () => {
    try {
      const s = await invoke<{ member_id: number; ip: string } | null>("session");
      setMe(s);
      setList(s ? (await invoke<{ members: Member[] }>("members")).members : []);
      setError("");
    } catch (e) { setError(String(e)); }
  };
  const pingOne = async (m: Member) => {
    setResults(r => ({ ...r, [m.id]: "Testing..." }));
    try { const p = await invoke<Ping>("ping_player", { ip: m.ip }); setResults(r => ({ ...r, [m.id]: quality(p) })); }
    catch (e) { setResults(r => ({ ...r, [m.id]: String(e) })); }
  };
  const pingAll = async () => {
    for (const m of latest.current.list) if (m.id !== latest.current.me?.member_id) await pingOne(m);
  };
  const saveProfiles = (next: Profile[]) => invoke("save_profiles", { list: next }).then(() => setProfiles(next)).catch(e => setError(String(e)));

  useEffect(() => { load(); invoke<Profile[]>("profiles").then(setProfiles); const t = setInterval(load, 5000); return () => clearInterval(t); }, []);
  useEffect(() => { if (!monitor) return; pingAll(); const t = setInterval(pingAll, 15000); return () => clearInterval(t); }, [monitor]);

  return (
    <div className="space-y-4">
      {error && <p role="alert">{error}</p>}
      <section className={box}>
        <p className="text-muted">Your virtual IP</p>
        <p className="text-3xl tabular-nums">{me?.ip ?? "Join a network first"}
          {me && <button className="ml-4 text-base underline" onClick={() => navigator.clipboard.writeText(me.ip)}>Copy IP</button>}</p>
      </section>
      {me && <section className={box}>
        <div className="flex gap-4 items-center">
          <button className="rounded-lg px-4 py-2 bg-accent" onClick={pingAll}>Ping everyone</button>
          <label className="text-muted"><input type="checkbox" checked={monitor} onChange={e => setMonitor(e.target.checked)} /> Monitor every 15 s</label>
        </div>
        {list.filter(m => m.id !== me.member_id).map(m => (
          <div key={m.id} className="flex gap-4 items-center">
            <span className="w-40">{m.device}</span>
            <span className="tabular-nums w-28">{m.ip} <button className="underline text-muted" onClick={() => navigator.clipboard.writeText(m.ip)}>Copy</button></span>
            <button className="underline" onClick={() => pingOne(m)}>Ping</button>
            <span className="text-muted">{results[m.id] ?? ""}</span>
          </div>))}
        {list.length < 2 && <p className="text-muted">No other players yet.</p>}
      </section>}
      <section className={box}>
        <h3 className="text-lg">How to play together</h3>
        <ol className="list-decimal ml-5 text-muted space-y-1">
          <li>Everyone joins the same network and keeps Nexlan running.</li>
          <li>The host starts a LAN or direct-connect game. Others connect using the host's virtual IP.</li>
          <li>If the game's LAN list does not show the host, use its connect-by-IP option instead.</li>
          <li>If connecting fails, Windows may treat the Nexlan adapter as a public network. In an Administrator PowerShell, run <code className="text-ink">Set-NetConnectionProfile -InterfaceAlias Nexlan -NetworkCategory Private</code>. Keep the firewall on.</li>
        </ol>
      </section>
      <section className={box}>
        <h3 className="text-lg">Game profiles</h3>
        <div className="flex gap-2 flex-wrap">
          {(["name", "game", "port", "note"] as const).map(k => (
            <input key={k} className={input} placeholder={k === "port" ? "port" : k} value={form[k]} onChange={e => setForm({ ...form, [k]: e.target.value })} />))}
          <button className="rounded-lg px-4 py-2 bg-accent disabled:opacity-40" disabled={!form.name || !form.game}
            onClick={() => { saveProfiles([...profiles, form]); setForm({ name: "", game: "", port: "", note: "" }); }}>Save profile</button>
        </div>
        {profiles.map((p, i) => (
          <p key={i} className="text-muted"><span className="text-ink">{p.name}</span>: {p.game}{p.port && `, port ${p.port}`}{p.note && `. ${p.note}`}{" "}
            <button className="underline" onClick={() => saveProfiles(profiles.filter((_, j) => j !== i))}>Delete</button></p>))}
      </section>
    </div>
  );
}
