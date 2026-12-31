import { useEffect, useState } from "react";
import { api } from "./api";
import type { Alert, KG, InvestigationData } from "./api";
import Graph from "./Graph";
import Trajectory from "./Trajectory";

// Verdicts de l'agent : libellé affiché et couleur
const VERDICTS: Record<string, { label: string; color: string }> = {
  true_positive:  { label: "Vrai positif",           color: "red" },
  false_positive: { label: "Faux positif",           color: "green" },
  benign:         { label: "Bénin",                  color: "green" },
  needs_review:   { label: "Revue manuelle requise", color: "amber" },
};

// Recommandations de l'agent : conseils pour l'analyste, jamais exécutés
const RECO_LABELS: Record<string, string> = {
  create_ticket: "Créer un ticket",
  reset_password_ticket: "Ticket de réinitialisation du mot de passe",
  quarantine_file: "Mise en quarantaine du fichier",
  no_action: "Aucune action",
};

function verdictInfo(v: string) {
  // Valeur inconnue : on l'affiche telle quelle, en gris (jamais interprétée)
  return VERDICTS[v] ?? { label: v, color: "" };
}

// « closed » = le workflow de l'agent est terminé (rien n'attend l'humain) : ce n'est PAS une alerte fermée
const STATUTS: Record<string, string> = {
  awaiting_approval: "en attente d'approbation",
  closed: "terminée, aucune action en attente",
};

function riskColor(score: number) {
  if (score < 35) return "var(--green)";
  if (score < 70) return "var(--amber)";
  return "var(--red)";
}

export default function Investigation({ alertId }: { alertId: string }) {
  const [alert, setAlert] = useState<Alert | null>(null);
  const [kg, setKg] = useState<KG>({ nodes: [], edges: [] });
  const [inv, setInv] = useState<InvestigationData | null>(null);
  const [error, setError] = useState("");
  const [invError, setInvError] = useState("");
  const [running, setRunning] = useState(false);

  useEffect(() => {
    setInv(null);
    setInvError("");
    api<Alert>(`/alerts/${alertId}`).then(setAlert).catch(e => setError(e.message));
    api<KG>(`/kg/${alertId}`).then(setKg).catch(() => {});
    api<InvestigationData>(`/investigations/${alertId}`).then(setInv).catch(e => setInvError(e.message));
  }, [alertId]);

  // Lance l'agent sur cette alerte, puis recharge le résultat.
  // Les actions proposées apparaissent dans l'onglet Approbations.
  const investigate = () => {
    setRunning(true);
    setInvError("");
    api(`/alerts/${alertId}/investigate`, { method: "POST" })
      .then(() => api<InvestigationData>(`/investigations/${alertId}`).then(setInv))
      .catch(e => setInvError(e.message))
      .finally(() => setRunning(false));
  };

  if (error) return <p className="note red" role="alert">{error}</p>;
  if (!alert) return <p>Chargement…</p>;

  const v = inv ? verdictInfo(inv.verdict) : null;
  const injection = inv?.injection_findings ?? [];

  return (
    <div className="stack">
      <div className="page-head">
        <h2>{alert.alert_id} : {alert.rule_title}</h2>
        <button className="btn-primary" onClick={investigate} disabled={running}>
          {running ? "Investigation en cours… (jusqu'à 60 s avec le modèle)" : "Investiguer"}
        </button>
      </div>

      <section className="card">
        <h3>Alerte</h3>
        <dl className="facts">
          <div><dt>Hôte</dt><dd>{alert.host}</dd></div>
          <div><dt>Utilisateur</dt><dd>{alert.user}</dd></div>
          <div><dt>IP source → destination</dt><dd>{alert.src_ip} → {alert.dst_ip}</dd></div>
          <div><dt>Processus</dt><dd>{alert.process}</dd></div>
        </dl>
        <code className="command">{alert.command_line}</code>
      </section>

      {invError && <p className="note amber" role="alert">{invError}</p>}

      {inv && v && (
        <>
          {!inv.incident_id && (
            <p className="note amber">
              Données d'exemple : cliquez sur « Investiguer » pour lancer l'agent sur cette alerte.
            </p>
          )}
          {injection.length > 0 && (
            <div className="note red injection" role="alert">
              <b>Injection de prompt détectée dans l'alerte</b>
              <div>Motifs : {injection.join(", ")}</div>
              <div>
                Le contenu de l'alerte n'est jamais traité comme une instruction.
                Aucune action automatique n'est proposée : revue par un analyste.
              </div>
            </div>
          )}

          <section className="card">
            <div className="summary">
              <div>
                <span className="summary-label">Verdict</span>
                <span className={`badge verdict ${v.color}`}>{v.label}</span>
              </div>
              <div className="risk">
                <span className="summary-label">Score de risque</span>
                <div className="risk-line">
                  <div className="risk-track">
                    <div className="risk-fill"
                         style={{ width: `${inv.risk_score}%`, background: riskColor(inv.risk_score) }} />
                  </div>
                  <b className="strong">{inv.risk_score}/100</b>
                </div>
              </div>
              {inv.incident_id && (
                <div>
                  <span className="summary-label">Incident</span>
                  <code>{inv.incident_id}</code>
                  {inv.status ? ` ${STATUTS[inv.status] ?? inv.status}` : ""}
                </div>
              )}
            </div>
            {inv.verdict === "needs_review" && (
              <p className="note amber">
                Le modèle n'est pas sûr : un analyste doit examiner cette alerte. Elle n'est jamais fermée automatiquement.
              </p>
            )}
            <p>{inv.explanation}</p>
          </section>

          {(inv.hypotheses?.length ?? 0) > 0 && (
            <section className="card">
              <h3>Hypothèses de l'agent</h3>
              <ul>{inv.hypotheses!.map((h, i) => <li key={i}>{h}</li>)}</ul>
            </section>
          )}

          {(inv.recommendations?.length ?? 0) > 0 && (
            <section className="card">
              <h3>Recommandations pour l'analyste (non exécutées)</h3>
              <ul>
                {inv.recommendations!.map((r, k) => (
                  <li key={k}>
                    <b className="strong">{RECO_LABELS[r.type] ?? r.type}</b>
                    {r.target ? ` → ${r.target}` : ""}
                    {r.justification ? ` : ${r.justification}` : ""}
                  </li>
                ))}
              </ul>
            </section>
          )}

          <Trajectory alertId={alertId} refreshKey={inv.incident_id} />

          <section className="card">
            <h3>Sources citées</h3>
            <ul className="rows">
              {inv.sources.map(s => (
                <li key={s.id}>
                  <code>{s.id}</code> ({s.type}) · score {s.score.toFixed(2)}{" "}
                  <span className={`badge ${s.trust === "trusted" ? "green" : "amber"}`}>{s.trust}</span>
                </li>
              ))}
            </ul>
          </section>

          {(inv.evidence?.length ?? 0) > 0 && (
            <section className="card">
              <h3>Éléments d'appui (base de connaissances et réponse du modèle)</h3>
              <ul className="rows">
                {inv.evidence!.map((e, i) => (
                  <li key={i}>
                    <b className="strong">{e.source}</b>{e.ref_id ? ` · ${e.ref_id}` : ""}
                    {typeof e.score === "number" ? ` · score ${e.score.toFixed(2)}` : ""} : {e.text}
                  </li>
                ))}
              </ul>
            </section>
          )}
        </>
      )}

      <section className="card">
        <h3>Graphe de connaissances (factice)</h3>
        <Graph kg={kg} />
      </section>
    </div>
  );
}