import { useEffect, useState } from "react";
import { api } from "./api";

type AuditEvent = { ts: string; event: string; [key: string]: unknown };

// Couleur selon le type d'événement ; le nom exact de l'événement reste affiché.
function eventColor(event: string) {
  if (/injection|fail|error|denied|refus/.test(event)) return "red";
  if (/reject/.test(event)) return "amber";
  if (/approv|execut/.test(event)) return "green";
  if (/investigation/.test(event)) return "blue";
  if (/action/.test(event)) return "violet";
  return "";
}

const show = (v: unknown) => (typeof v === "string" ? v : JSON.stringify(v));

export default function Audit() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [error, setError] = useState("");

  const load = () =>
    api<AuditEvent[]>("/audit").then(setEvents).catch(e => setError(e.message));

  useEffect(() => { load(); }, []);

  return (
    <div className="stack">
      <div className="page-head">
        <h2>Journal d'audit</h2>
        <button onClick={load}>Rafraîchir</button>
      </div>
      {error && <p className="note red" role="alert">{error}</p>}
      <div className="table-wrap">
        <table>
          <thead>
            <tr><th>Date</th><th>Événement</th><th>Détails</th></tr>
          </thead>
          <tbody>
            {[...events].reverse().map((e, i) => {
              const { ts, event, ...rest } = e;
              return (
                <tr key={`${ts}-${i}`}>
                  <td className="nowrap">{new Date(ts).toLocaleString("fr-FR")}</td>
                  <td><span className={`badge ${eventColor(event)}`}>{event}</span></td>
                  <td>
                    <div className="pairs">
                      {Object.entries(rest).map(([k, v]) => <div key={k}><span>{k}:</span> {show(v)}</div>)}
                    </div>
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
