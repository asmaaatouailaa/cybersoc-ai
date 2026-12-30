import { useEffect, useState } from "react";
import { api, hasToken, setToken } from "./api";
import type { User } from "./api";
import Login from "./Login";
import Logo from "./Logo";
import Incidents from "./Incidents";
import Investigation from "./Investigation";
import KGExplorer from "./KGExplorer";
import Approvals from "./Approvals";
import Audit from "./Audit";

type Tab = "incidents" | "investigation" | "kg" | "approbations" | "audit";

const TABS: { id: Tab; label: string }[] = [
  { id: "incidents", label: "Incidents" },
  { id: "investigation", label: "Investigation" },
  { id: "kg", label: "Graphe" },
  { id: "approbations", label: "Approbations" },
  { id: "audit", label: "Audit" },
];

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [checking, setChecking] = useState(hasToken());
  const [tab, setTab] = useState<Tab>("incidents");
  const [alertId, setAlertId] = useState<string | null>(null);

  const loadUser = () =>
    api<User>("/me").then(setUser).catch(() => setUser(null)).finally(() => setChecking(false));

  useEffect(() => { document.title = "CyberSOC AI"; }, []);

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

  if (checking) return <p className="page">Chargement…</p>;
  if (!user) return <Login onSuccess={loadUser} />;

  return (
    <>
      <header className="topbar">
        <div className="topbar-inner">
          <h1 className="brand"><Logo size={34} /><div>CyberSOC <span>AI</span></div></h1>
          <nav className="tabs">
            {TABS.map(t => (
              <button
                key={t.id}
                className="tab"
                aria-current={tab === t.id ? "page" : undefined}
                disabled={t.id === "investigation" && !alertId}
                title={t.id === "investigation" && !alertId ? "Choisissez d'abord une alerte dans Incidents" : undefined}
                onClick={() => setTab(t.id)}
              >
                {t.label}
              </button>
            ))}
          </nav>
          <div className="user">
            <span>{user.username} <small>({user.role})</small></span>
            <button onClick={logout}>Déconnexion</button>
          </div>
        </div>
      </header>

      <main className="page">
        {tab === "incidents" && <Incidents onOpen={openAlert} />}
        {tab === "investigation" && alertId && <Investigation key={alertId} alertId={alertId} />}
        {tab === "kg" && <KGExplorer />}
        {tab === "approbations" && <Approvals user={user} />}
        {tab === "audit" && <Audit />}
      </main>
    </>
  );
}
