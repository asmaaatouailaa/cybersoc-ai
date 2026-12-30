export const API = import.meta.env.VITE_API_URL ?? "http://localhost:8000";

export type User = { username: string; role: string };
export type Alert = {
  alert_id: string; timestamp: string; source: string; rule_title: string;
  host: string; user: string; src_ip: string; dst_ip: string;
  process: string; command_line: string;
};
export type KG = {
  nodes: { id: string; label: string }[];
  edges: { from: string; to: string }[];
};
export type Source = { id: string; type: string; score: number; trust: string };
export type ActionItem = {
  action_id: string; type: string; target: string;
  params: Record<string, unknown>; justification: string;
  risk_level: string; status: string;
};
export type Evidence = { source: string; ref_id?: string | null; text: string; score?: number | null };
export type Recommendation = { type: string; target?: string | null; justification: string };
export type InvestigationData = {
  alert_id: string; verdict: string; risk_score: number;
  explanation: string; sources: Source[];
  incident_id?: string; status?: string; risk_level?: string;
  hypotheses?: string[]; evidence?: Evidence[];recommendations?: Recommendation[]; injection_findings?: string[];
};

let token: string | null = sessionStorage.getItem("token");

export function setToken(t: string | null) {
  token = t;
  if (t) sessionStorage.setItem("token", t);
  else sessionStorage.removeItem("token");
}

export const hasToken = () => token !== null;

export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  const res = await fetch(`${API}${path}`, {
    ...options,
    headers: { ...(options.headers ?? {}), ...(token ? { Authorization: `Bearer ${token}` } : {}) },
  });
  if (res.status === 401) {
    setToken(null);
    window.dispatchEvent(new Event("logout"));
    throw new Error("Session expirée");
  }
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    const detail = body.detail;
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail ?? res.statusText));
  }
  return res.json();
}

export async function login(username: string, password: string) {
  const res = await fetch(`${API}/login`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ username, password }),
  });
  if (!res.ok) throw new Error("Identifiants invalides");
  const data = await res.json();
  setToken(data.access_token);
}