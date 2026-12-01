import { useEffect, useState } from "react";
import { api } from "./api";

type AuditEvent = { ts: string; event: string; [key: string]: unknown };

export default function Audit() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [error, setError] = useState("");

  const load = () =>
    api<AuditEvent[]>("/audit").then(setEvents).catch(e => setError(e.message));

  useEffect(() => { load(); }, []);

  return (
    <div>
      <h2>Journal d'audit</h2>
      <button onClick={load}>Rafraîchir</button>
      {error && <p style={{ color: "crimson" }}>{error}</p>}
      <table cellPadding={6} style={{ borderCollapse: "collapse", marginTop: 12 }}>
        <thead>
          <tr style={{ textAlign: "left", borderBottom: "1px solid #888" }}>
            <th>Date</th><th>Événement</th><th>Détails</th>
          </tr>
        </thead>
        <tbody>
          {[...events].reverse().map((e, i) => {
            const { ts, event, ...rest } = e;
            return (
              <tr key={`${ts}-${i}`} style={{ borderBottom: "1px solid #444" }}>
                <td style={{ whiteSpace: "nowrap" }}>{new Date(ts).toLocaleString("fr-FR")}</td>
                <td><b>{event}</b></td>
                <td><code>{JSON.stringify(rest)}</code></td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}