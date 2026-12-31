import { useEffect, useState } from "react";
import { api } from "./api";

type Step = { node: string; changes: Record<string, unknown> };
type TrajectoryData = { incident_id: string; steps: Step[]; waiting_for: string[] };

// Noms affichés des nœuds du graphe de l'agent
const NODES: Record<string, string> = {
  triage: "Triage",
  retrieve: "Recherche (RAG)",
  investigate: "Investigation (modèle)",
  response: "Réponse",
  validate_action: "Validation des actions",
  escalate: "Escalade vers l'analyste",
  human_approval: "Approbation humaine",
};

const FIELDS: Record<string, string> = {
  risk: "risque",
  verdict: "verdict",
  hypotheses: "hypothèses",
  evidence: "éléments retrouvés",
  proposed_actions: "actions proposées",
  recommendations: "recommandations",
  approvals: "approbations",
  context: "contexte",
};

function show(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (typeof value === "object") {
    const v = value as Record<string, unknown>;
    if ("count" in v) return `${String(v.count)}${v.last ? ` (dernier : ${String(v.last)})` : ""}`;
    return Object.entries(v).map(([k, x]) => `${k} = ${String(x)}`).join(", ");
  }
  return String(value);
}

function label(node: string): string {
  return node.split("+").map(n => NODES[n] ?? n).join(" + ");
}

export default function Trajectory({ alertId, refreshKey }: { alertId: string; refreshKey?: string }) {
  const [data, setData] = useState<TrajectoryData | null>(null);

  useEffect(() => {
    setData(null);
    api<TrajectoryData>(`/investigations/${alertId}/trajectory`).then(setData).catch(() => setData(null));
  }, [alertId, refreshKey]);

  // Pas de trajectoire (données simulées, agent indisponible) : on n'affiche rien
  if (!data || data.steps.length === 0) return null;

  return (
    <div>
      <h4>Trajectoire de l'agent</h4>
      <ol>
        {data.steps.map((s, i) => (
          <li key={i}>
            <b>{label(s.node)}</b>
            {Object.entries(s.changes).map(([k, v]) => (
              <div key={k} style={{ marginLeft: 12 }}>{FIELDS[k] ?? k} : {show(v)}</div>
            ))}
          </li>
        ))}
      </ol>
      {data.waiting_for.length > 0 && (
        <p style={{ color: "#e08a1e" }}>En attente : {label(data.waiting_for.join("+"))}</p>
      )}
    </div>
  );
}