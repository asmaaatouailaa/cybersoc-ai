import { useEffect, useState } from "react";
const API = import.meta.env.VITE_API_URL ?? "http://localhost:8000";

type Alert = { alert_id: string; rule_title: string; host: string; user: string;
  src_ip: string; dst_ip: string; process: string; command_line: string; timestamp: string };
type Action = { action_id: string; type: string; target: string; status: string; risk_level: string };
type KG = { nodes: { id: string; label: string }[]; edges: { from: string; to: string }[] };

function Graph({ kg }: { kg: KG }) {
  if (kg.nodes.length === 0) return <p>Pas de graphe pour cette alerte.</p>;
  const W = 420, H = 240, cx = W / 2, cy = H / 2, r = 85;
  const pos: Record<string, { x: number; y: number }> = {};
  kg.nodes.forEach((n, i) => {
    const a = (2 * Math.PI * i) / kg.nodes.length;
    pos[n.id] = { x: cx + r * Math.cos(a), y: cy + r * Math.sin(a) };
  });
  return (
    <svg width={W} height={H} style={{ border: "1px solid #888", borderRadius: 8 }}>
      {kg.edges.map((e, i) => pos[e.from] && pos[e.to] && (
        <line key={i} x1={pos[e.from].x} y1={pos[e.from].y} x2={pos[e.to].x} y2={pos[e.to].y} stroke="#888" />
      ))}
      {kg.nodes.map(n => (
        <g key={n.id}>
          <circle cx={pos[n.id].x} cy={pos[n.id].y} r={16} fill="#2E6FBF" />
          <text x={pos[n.id].x} y={pos[n.id].y + 32} textAnchor="middle" fontSize={11} fill="currentColor">
            {n.id} ({n.label})
          </text>
        </g>
      ))}
    </svg>
  );
}

export default function App() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [actions, setActions] = useState<Action[]>([]);
  const [selected, setSelected] = useState<Alert | null>(null);
  const [kg, setKg] = useState<KG>({ nodes: [], edges: [] });

  const load = () => {
    fetch(`${API}/alerts`).then(r => r.json()).then(setAlerts);
    fetch(`${API}/actions`).then(r => r.json()).then(setActions);
  };
  useEffect(load, []);

  const openAlert = (id: string) => {
    fetch(`${API}/alerts/${id}`).then(r => r.json()).then(setSelected);
    fetch(`${API}/kg/${id}`).then(r => r.json()).then(setKg);
  };
  const approve = (id: string) =>
    fetch(`${API}/actions/${id}/approve`, { method: "POST" }).then(load);

  return (
    <div style={{ padding: 24, textAlign: "left" }}>
      <h1>CyberSOC AI</h1>

      <h2>Alertes</h2>
      <ul>
        {alerts.map(a => (
          <li key={a.alert_id}>
            <button onClick={() => openAlert(a.alert_id)}>
              {a.alert_id} – {a.rule_title} ({a.host})
            </button>
          </li>
        ))}
      </ul>

      {selected && (
        <div>
          <h2>Détail de {selected.alert_id}</h2>
          <p>Hôte : {selected.host} · Utilisateur : {selected.user}</p>
          <p>IP : {selected.src_ip} → {selected.dst_ip}</p>
          <p>Processus : {selected.process}</p>
          <p>Commande : <code>{selected.command_line}</code></p>
          <h3>Graphe de connaissances (factice)</h3>
          <Graph kg={kg} />
        </div>
      )}

      <h2>Actions à approuver</h2>
      {actions.map(a => (
        <div key={a.action_id}>
          {a.type} → {a.target} [{a.risk_level}] <b>{a.status}</b>{" "}
          <button disabled={a.status !== "proposed"} onClick={() => approve(a.action_id)}>Approuver</button>
        </div>
      ))}
    </div>
  );
}