import { useEffect, useState } from "react";
import { api } from "./api";
import type { ActionItem, User } from "./api";

type Step = "validate" | "approve" | "reject" | "execute";

const STATUS: Record<string, { label: string; color: string }> = {
  proposed:  { label: "Proposée",  color: "" },
  validated: { label: "Validée",   color: "blue" },
  approved:  { label: "Approuvée", color: "green" },
  rejected:  { label: "Rejetée",   color: "red" },
  executed:  { label: "Exécutée",  color: "violet" },
};

const RISK_COLOR: Record<string, string> = { low: "green", medium: "amber", high: "red", critical: "red" };

export default function Approvals({ user }: { user: User }) {
  const [actions, setActions] = useState<ActionItem[]>([]);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const canApprove = user.role === "approbateur" || user.role === "administrateur";

  const load = () =>
    api<ActionItem[]>("/actions").then(setActions).catch(e => setError(e.message));

  useEffect(() => { load(); }, []);

  const run = async (id: string, step: Step) => {
    setError("");
    setMessage("");
    try {
      const res = await api<any>(`/actions/${id}/${step}`, { method: "POST" });
      if (step === "validate") {
        setMessage(res.validation.ok
          ? `${id} : validation réussie`
          : `${id} refusée : ${res.validation.errors.join(" ; ")}`);
      } else if (step === "execute") {
        setMessage(res.result.log);
      } else {
        setMessage(`${id} : ${step === "approve" ? "approuvée" : "rejetée"}`);
      }
    } catch (e) {
      setError((e as Error).message);
    }
    load();
  };

  return (
    <div className="stack">
      <div className="page-head">
        <h2>File d'approbation</h2>
        {!canApprove && <span className="muted">Rôle approbateur requis pour approuver, rejeter ou exécuter.</span>}
      </div>
      {message && <p className={`note ${message.includes("refusée") ? "red" : "green"}`} role="status">{message}</p>}
      {error && <p className="note red" role="alert">{error}</p>}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Action</th><th>Paramètres</th><th>Risque</th><th>Justification</th><th>Statut</th><th></th>
            </tr>
          </thead>
          <tbody>
            {actions.map(a => (
              <tr key={a.action_id}>
                <td>
                  <div className="strong">{a.type} → {a.target}</div>
                  <small className="muted">{a.action_id}</small>
                </td>
                <td><code>{JSON.stringify(a.params)}</code></td>
                <td><span className={`badge ${RISK_COLOR[a.risk_level] ?? ""}`}>{a.risk_level}</span></td>
                <td>{a.justification}</td>
                <td>
                  <span className={`badge ${STATUS[a.status]?.color ?? ""}`}>{STATUS[a.status]?.label ?? a.status}</span>
                </td>
                <td>
                  <div className="btn-row">
                    {a.status === "proposed" &&
                      <button onClick={() => run(a.action_id, "validate")}>Valider</button>}
                    {canApprove && a.status === "validated" &&
                      <button className="btn-ok" onClick={() => run(a.action_id, "approve")}>Approuver</button>}
                    {canApprove && (a.status === "proposed" || a.status === "validated") &&
                      <button className="btn-danger" onClick={() => run(a.action_id, "reject")}>Rejeter</button>}
                    {canApprove && a.status === "approved" &&
                      <button className="btn-primary" onClick={() => run(a.action_id, "execute")}>Exécuter (sandbox)</button>}
                    {!canApprove && a.status === "validated" &&
                      <span className="muted">En attente d'un approbateur</span>}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {actions.length === 0 && <p className="empty">Aucune action proposée pour le moment.</p>}
      </div>
    </div>
  );
}
