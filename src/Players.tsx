import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

type Member = { id: number; device: string; ip: string; owner: boolean; online: boolean };

export function Players() {
  const [list, setList] = useState<Member[] | null>(null);
  const [me, setMe] = useState<number | null>(null);
  const [modes, setModes] = useState<Record<number, string>>({});
  const [error, setError] = useState("");
  const load = async () => {
    try {
      const s = await invoke<{ member_id: number } | null>("session");
      setMe(s?.member_id ?? null);
      setList(s ? (await invoke<{ members: Member[] }>("members")).members : null);
      const c = await invoke<{ id: number; mode: string }[]>("connections");
      setModes(Object.fromEntries(c.map(x => [x.id, x.mode])));
      setError("");
    } catch (e) { setError(String(e)); }
  };
  useEffect(() => { load(); const t = setInterval(load, 5000); return () => clearInterval(t); }, []);
  const iAmOwner = !!list?.some(m => m.id === me && m.owner);
  const remove = (id: number) => invoke("remove_member", { member: id }).then(load).catch(e => setError(String(e)));
  if (error) return <p role="alert">{error}</p>;
  if (!list) return <p className="text-muted">Join or create a network to see its players.</p>;
  return (
    <table className="w-full text-left">
      <thead className="text-muted text-sm"><tr><th className="p-2">Device</th><th>Virtual IP</th><th>Status</th><th>Connection</th><th></th></tr></thead>
      <tbody>{list.map(m => (
        <tr key={m.id} className="bg-panel">
          <td className="p-3">{m.device}{m.owner && " (host)"}{m.id === me && " (you)"}</td>
          <td className="tabular-nums">{m.ip} <button className="underline text-muted" onClick={() => navigator.clipboard.writeText(m.ip)}>Copy</button></td>
          <td className={m.online ? "text-ok" : "text-muted"}>{m.online ? "Online" : "Offline"}</td>
          <td className="text-muted">{m.id === me ? "" : ({ direct: "Direct", relay: "Relay", none: "Not connected" } as Record<string, string>)[modes[m.id]] ?? "Engine not running"}</td>
          <td>{iAmOwner && m.id !== me && <button className="underline" onClick={() => remove(m.id)}>Remove</button>}</td>
        </tr>))}</tbody>
    </table>
  );
}
