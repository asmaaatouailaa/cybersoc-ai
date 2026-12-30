import { useEffect, useState } from "react";
import { api } from "./api";
import type { ActionItem, Alert, InvestigationData } from "./api";

const VERDICTS: Record<string, { label: string; color: string }> = {
  true_positive:  { label: "Vrai positif",    color: "red" },
  false_positive: { label: "Faux positif",    color: "green" },
  benign:         { label: "Bénin",           color: "green" },
  needs_review:   { label: "Revue manuelle",  color: "amber" },
};

// Limite le nombre d'appels à l'API quand beaucoup d'alertes sont chargées
const MAX_RESULTS = 50;

function riskColor(score: number) {
  if (score < 35) return "var(--green)";
  if (score < 70) return "var(--amber)";
  return "var(--red)";
}

export default function Incidents({ onOpen }: { onOpen: (id: string) => void }) {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [results, setResults] = useState<Record<string, InvestigationData>>({});
  const [actions, setActions] = useState<ActionItem[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    api<Alert[]>("/alerts").then(list => {
      setAlerts(list);
      // Une alerte sans investigation renvoie une erreur : elle reste « Non analysée »
      list.slice(0, MAX_RESULTS).forEach(a =>
        api<InvestigationData>(`/investigations/${a.alert_id}`)
          // Sans incident_id, c'est une donnée d'exemple et non un résultat de l'agent : on l'ignore
          .then(r => { if (r.incident_id) setResults(prev => ({ ...prev, [a.alert_id]: r })); })
          .catch(() => {}));
    }).catch(e => setError(e.message));
    api<ActionItem[]>("/actions").then(setActions).catch(() => {});
  }, []);

  const done = Object.values(results);
  const stats = [
    { label: "Alertes", value: alerts.length, color: "var(--text-h)" },
    { label: "Analysées", value: done.length, color: "var(--blue)" },
    { label: "Vrais positifs", value: done.filter(r => r.verdict === "true_positive").length, color: "var(--red)" },
    { label: "Injections détectées", value: done.filter(r => (r.injection_findings?.length ?? 0) > 0).length, color: "var(--amber)" },
    { label: "Actions à traiter", value: actions.filter(a => a.action_id.startsWith("INC-") && ["proposed", "validated", "approved"].includes(a.status)).length, color: "var(--violet)" },
  ];

  return (
    <div className="stack">
      <div className="page-head"><h2>Incidents</h2></div>
      {error && <p className="note red" role="alert">{error}</p>}

      <dl className="stats">
        {stats.map(s => (
          <div key={s.label}>
            <dt>{s.label}</dt>
            <dd style={{ color: s.color }}>{s.value}</dd>
          </div>
        ))}
      </dl>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Alerte</th><th>Heure</th><th>Hôte</th><th>Source</th><th>Verdict</th><th>Risque</th><th></th>
            </tr>
          </thead>
          <tbody>
            {alerts.map(a => {
              const r = results[a.alert_id];
              const v = r && (VERDICTS[r.verdict] ?? { label: r.verdict, color: "" });
              return (
                <tr key={a.alert_id}>
                  <td>
                    <div className="strong">{a.rule_title}</div>
                    <small className="muted">{a.alert_id}</small>
                  </td>
                  <td className="nowrap">{new Date(a.timestamp).toLocaleString("fr-FR")}</td>
                  <td>
                    <div>{a.host}</div>
                    <small className="muted">{a.user}</small>
                  </td>
                  <td>{a.source}</td>
                  <td>
                    {v ? <span className={`badge ${v.color}`}>{v.label}</span>
                       : <span className="muted">Non analysée</span>}
                    {(r?.injection_findings?.length ?? 0) > 0 &&
                      <> <span className="badge amber">Injection</span></>}
                  </td>
                  <td>
                    {r ? (
                      <div className="risk-line risk-cell">
                        <div className="risk-track">
                          <div className="risk-fill"
                               style={{ width: `${r.risk_score}%`, background: riskColor(r.risk_score) }} />
                        </div>
                        <b className="strong">{r.risk_score}</b>
                      </div>
                    ) : <span className="muted">–</span>}
                  </td>
                  <td>
                    <button onClick={() => onOpen(a.alert_id)}>{r ? "Voir l'analyse" : "Investiguer"}</button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
