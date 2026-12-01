import { useEffect, useState } from "react";
import { api } from "./api";
import type { Alert } from "./api";

export default function Incidents({ onOpen }: { onOpen: (id: string) => void }) {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    api<Alert[]>("/alerts").then(setAlerts).catch(e => setError(e.message));
  }, []);

  return (
    <div>
      <h2>Incidents</h2>
      {error && <p style={{ color: "crimson" }}>{error}</p>}
      <table cellPadding={6} style={{ borderCollapse: "collapse" }}>
        <thead>
          <tr style={{ textAlign: "left", borderBottom: "1px solid #888" }}>
            <th>ID</th><th>Heure</th><th>Règle</th><th>Hôte</th><th>Utilisateur</th><th>Source</th><th></th>
          </tr>
        </thead>
        <tbody>
          {alerts.map(a => (
            <tr key={a.alert_id} style={{ borderBottom: "1px solid #444" }}>
              <td>{a.alert_id}</td>
              <td>{new Date(a.timestamp).toLocaleString("fr-FR")}</td>
              <td>{a.rule_title}</td>
              <td>{a.host}</td>
              <td>{a.user}</td>
              <td>{a.source}</td>
              <td><button onClick={() => onOpen(a.alert_id)}>Investiguer</button></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}