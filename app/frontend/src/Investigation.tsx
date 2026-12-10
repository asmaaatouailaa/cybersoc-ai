import { useEffect, useState } from "react";
import { api } from "./api";
import type { Alert, KG, InvestigationData } from "./api";
import Graph from "./Graph";

function riskColor(score: number) {
  if (score < 35) return "#2e9e5b";
  if (score < 70) return "#e08a1e";
  return "#cc3333";
}

export default function Investigation({ alertId }: { alertId: string }) {
  const [alert, setAlert] = useState<Alert | null>(null);
  const [kg, setKg] = useState<KG>({ nodes: [], edges: [] });
  const [inv, setInv] = useState<InvestigationData | null>(null);
  const [error, setError] = useState("");
  const [invError, setInvError] = useState("");

  useEffect(() => {
    api<Alert>(`/alerts/${alertId}`).then(setAlert).catch(e => setError(e.message));
    api<KG>(`/kg/${alertId}`).then(setKg).catch(() => {});
    api<InvestigationData>(`/investigations/${alertId}`).then(setInv).catch(e => setInvError(e.message));
  }, [alertId]);

  if (error) return <p style={{ color: "crimson" }}>{error}</p>;
  if (!alert) return <p>Chargement…</p>;

  return (
    <div>
      <h2>Investigation {alert.alert_id} : {alert.rule_title}</h2>

      <h3>Alerte</h3>
      <p>Hôte : {alert.host} · Utilisateur : {alert.user}</p>
      <p>IP : {alert.src_ip} → {alert.dst_ip}</p>
      <p>Processus : {alert.process}</p>
      <p>Commande : <code>{alert.command_line}</code></p>

      <h3>Analyse</h3>
      {invError && <p>Aucune investigation disponible ({invError}).</p>}
      {inv && (
        <div>
          <p>Verdict : <b>{inv.verdict}</b></p>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <span>Score de risque :</span>
            <div style={{ width: 200, height: 12, background: "#444", borderRadius: 6 }}>
              <div style={{ width: `${inv.risk_score}%`, height: "100%",
                            background: riskColor(inv.risk_score), borderRadius: 6 }} />
            </div>
            <b>{inv.risk_score}/100</b>
          </div>
          <p>{inv.explanation}</p>

          <h4>Sources citées</h4>
          <ul>
            {inv.sources.map(s => (
              <li key={s.id}>
                {s.id} ({s.type}) · score {s.score.toFixed(2)} ·{" "}
                <b style={{ color: s.trust === "trusted" ? "#2e9e5b" : "#e08a1e" }}>{s.trust}</b>
              </li>
            ))}
          </ul>
        </div>
      )}

      <h3>Graphe de connaissances (factice)</h3>
      <Graph kg={kg} />
    </div>
  );
}