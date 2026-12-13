import { useEffect, useState } from "react";
import { api, hasToken, setToken } from "./api";
import type { User } from "./api";
import Login from "./Login";
import Incidents from "./Incidents";
import Investigation from "./Investigation";
import KGExplorer from "./KGExplorer";
import Approvals from "./Approvals";
import Audit from "./Audit";

type Tab = "incidents" | "investigation" | "kg" | "approbations" | "audit";

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [checking, setChecking] = useState(hasToken());
  const [tab, setTab] = useState<Tab>("incidents");
  const [alertId, setAlertId] = useState<string | null>(null);

  const loadUser = () =>
    api<User>("/me").then(setUser).catch(() => setUser(null)).finally(() => setChecking(false));

  useEffect(() => {
    if (hasToken()) loadUser();
    const onLogout = () => setUser(null);
    window.addEventListener("logout", onLogout);
    return () => window.removeEventListener("logout", onLogout);
  }, []);

  const logout = () => {
    setToken(null);
    setUser(null);
    setTab("incidents");
    setAlertId(null);
  };

  const openAlert = (id: string) => {
    setAlertId(id);
    setTab("investigation");
  };

  if (checking) return <p style={{ padding: 24 }}>Chargement…</p>;
  if (!user) return <Login onSuccess={loadUser} />;

  const tabStyle = (t: Tab) => ({ fontWeight: tab === t ? "bold" : "normal", marginRight: 8 });

  return (
    <div style={{ padding: 24, textAlign: "left" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <h1 style={{ margin: 0 }}>CyberSOC AI</h1>
        <div>
          {user.username} ({user.role}){" "}
          <button onClick={logout}>Déconnexion</button>
        </div>
      </div>

      <nav style={{ margin: "16px 0" }}>
        <button style={tabStyle("incidents")} onClick={() => setTab("incidents")}>Incidents</button>
        <button style={tabStyle("investigation")} disabled={!alertId}
                onClick={() => setTab("investigation")}>Investigation</button>
        <button style={tabStyle("kg")} onClick={() => setTab("kg")}>Graphe</button>
        <button style={tabStyle("approbations")} onClick={() => setTab("approbations")}>Approbations</button>
        <button style={tabStyle("audit")} onClick={() => setTab("audit")}>Audit</button>
      </nav>

      {tab === "incidents" && <Incidents onOpen={openAlert} />}
      {tab === "investigation" && alertId && <Investigation key={alertId} alertId={alertId} />}
      {tab === "kg" && <KGExplorer />}
      {tab === "approbations" && <Approvals user={user} />}
      {tab === "audit" && <Audit />}
    </div>
  );
}