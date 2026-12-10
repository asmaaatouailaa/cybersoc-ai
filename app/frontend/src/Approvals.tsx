import { useEffect, useState } from "react";
import { api } from "./api";
import type { ActionItem, User } from "./api";

type Step = "validate" | "approve" | "reject" | "execute";

const STATUS_COLOR: Record<string, string> = {
  proposed: "#888", validated: "#2E6FBF", approved: "#2e9e5b",
  rejected: "#cc3333", executed: "#7a4fc0",
};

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
    <div>
      <h2>File d'approbation</h2>
      {message && <p style={{ color: message.includes("refusée") ? "crimson" : "#2e9e5b" }}>{message}</p>}
      {error && <p style={{ color: "crimson" }}>{error}</p>}
      {!canApprove && <p><i>Rôle approbateur requis pour approuver, rejeter ou exécuter.</i></p>}

      <table cellPadding={6} style={{ borderCollapse: "collapse" }}>
        <thead>
          <tr style={{ textAlign: "left", borderBottom: "1px solid #888" }}>
            <th>ID</th><th>Action</th><th>Paramètres</th><th>Risque</th>
            <th>Justification</th><th>Statut</th><th></th>
          </tr>
        </thead>
        <tbody>
          {actions.map(a => (
            <tr key={a.action_id} style={{ borderBottom: "1px solid #444" }}>
              <td>{a.action_id}</td>
              <td>{a.type} → <b>{a.target}</b></td>
              <td><code>{JSON.stringify(a.params)}</code></td>
              <td>{a.risk_level}</td>
              <td>{a.justification}</td>
              <td><b style={{ color: STATUS_COLOR[a.status] ?? "inherit" }}>{a.status}</b></td>
              <td style={{ whiteSpace: "nowrap" }}>
                {a.status === "proposed" && <button onClick={() => run(a.action_id, "validate")}>Valider</button>}{" "}
                {canApprove && a.status === "validated" &&
                  <button onClick={() => run(a.action_id, "approve")}>Approuver</button>}{" "}
                {canApprove && (a.status === "proposed" || a.status === "validated") &&
                  <button onClick={() => run(a.action_id, "reject")}>Rejeter</button>}
                {canApprove && a.status === "approved" &&
                  <button onClick={() => run(a.action_id, "execute")}>Exécuter (sandbox)</button>}
                {!canApprove && a.status === "validated" && <i>En attente d'un approbateur</i>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}