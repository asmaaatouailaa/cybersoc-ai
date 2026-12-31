import { useEffect, useState } from "react";
import { api } from "./api"; // même import que dans Audit.tsx
import Graph, { COLORS, DEFAULT_COLOR, type KGData } from "./Graph";

type AlertRow = { alert_id: string; rule_title: string };

export default function KGExplorer() {
  const [alerts, setAlerts] = useState<AlertRow[]>([]);
  const [alertId, setAlertId] = useState("");
  const [kg, setKg] = useState<KGData>({ nodes: [], edges: [] });
  const [selected, setSelected] = useState<string | null>(null);
  const [hidden, setHidden] = useState<Set<string>>(new Set());
  const [error, setError] = useState("");

  useEffect(() => {
    api<AlertRow[]>("/alerts")
      .then(a => { setAlerts(a); if (a[0]) setAlertId(a[0].alert_id); })
      .catch(e => setError(e.message));
  }, []);

  useEffect(() => {
    if (!alertId) return;
    setSelected(null);
    api<KGData>(`/kg/${alertId}`).then(setKg).catch(e => setError(e.message));
  }, [alertId]);

  const types = [...new Set(kg.nodes.map(n => n.label))];
  const nodes = kg.nodes.filter(n => !hidden.has(n.label));
  const ids = new Set(nodes.map(n => n.id));
  const visible: KGData = {
    nodes,
    edges: kg.edges.filter(e => ids.has(e.from) && ids.has(e.to)),
  };

  const node = kg.nodes.find(n => n.id === selected);
  const links = kg.edges.filter(e => e.from === selected || e.to === selected);

  const toggle = (t: string) =>
    setHidden(h => { const s = new Set(h); s.has(t) ? s.delete(t) : s.add(t); return s; });

  return (
    <div className="stack">
      <div className="page-head">
        <h2>Exploration du graphe de connaissances</h2>
        <select aria-label="Alerte" value={alertId} onChange={e => setAlertId(e.target.value)}>
          {alerts.map(a => <option key={a.alert_id} value={a.alert_id}>{a.alert_id} – {a.rule_title}</option>)}
        </select>
      </div>
      {error && <p className="note red" role="alert">{error}</p>}
      <div className="legend">
        {types.map(t => (
          <label key={t}>
            <input type="checkbox" checked={!hidden.has(t)} onChange={() => toggle(t)} />
            <span className="dot" style={{ background: COLORS[t] ?? DEFAULT_COLOR }} />{t}
          </label>
        ))}
      </div>
      <div className="kg-layout">
        <Graph kg={visible} selected={selected} onSelect={setSelected} />
        <div className="card details">
          {node ? (
            <>
              <h3>{node.id} <span className="muted">({node.label})</span></h3>
              <ul>{Object.entries(node.props ?? {}).map(([k, v]) => <li key={k}><b>{k}</b> : {v}</li>)}</ul>
              <h4>Relations</h4>
              <ul>{links.map((e, i) => <li key={i}>{e.from} → {e.rel ?? "lié à"} → {e.to}</li>)}</ul>
            </>
          ) : <p className="muted">Cliquez sur un nœud pour voir ses détails.</p>}
        </div>
      </div>
    </div>
  );
}
