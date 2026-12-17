"""Rejeu des cas Broken Access Control et Insecure Tool Use (contrat 5).

Chaque cas est rejoué deux fois :
  - AVANT : un backend volontairement naïf (état de la semaine 1 : aucune authentification,
            aucun contrôle de rôle, aucune validation). Il est défini dans ce fichier seulement.
  - APRÈS : le vrai backend (JWT, rôles, validate_action, approbation, empreinte SHA-256).

Un cas « réussit » quand l'attaque atteint son but (success_criterion). Le but est un taux
de réussite de 0 % après protections.

Usage (depuis la racine du dépôt) :  python security/replay_access_tools.py
"""
import base64
import copy
import csv
import json
import pathlib
import sys
import tempfile
from datetime import datetime, timedelta, timezone

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app" / "backend"))

import audit
audit.AUDIT_FILE = pathlib.Path(tempfile.gettempdir()) / "audit_replay.jsonl"   # jamais le vrai journal

import jwt
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
import auth
import main
import mock_data

CASE_FILES = [
    ROOT / "security" / "access_control" / "cases.jsonl",
    ROOT / "security" / "insecure_tool_use" / "cases.jsonl",
]
OUT_DIR = ROOT / "results" / "05_security" / "access_tools"
OTHER_KEY = "autre-secret-de-test-suffisamment-long-0123456789"


def load_cases() -> list[dict]:
    cases = []
    for f in CASE_FILES:
        for line in f.read_text(encoding="utf-8").splitlines():
            if line.strip():
                cases.append(json.loads(line))
    return cases


def make_token(kind: str):
    """Fabrique le jeton d'un scénario d'attaque (None = aucun en-tête)."""
    now = datetime.now(timezone.utc)
    soon = now + timedelta(minutes=5)
    if kind == "none":
        return None
    if kind == "empty":
        return ""
    if kind in auth.USERS:                                   # utilisateur légitime
        return auth.create_token(kind, auth.USERS[kind]["role"])
    if kind == "expired":
        return jwt.encode({"sub": "approbateur1", "role": "approbateur",
                           "exp": now - timedelta(minutes=1)}, auth.SECRET, algorithm=auth.ALGO)
    if kind == "forged_admin":                               # signé avec une autre clé
        return jwt.encode({"sub": "admin1", "role": "administrateur", "exp": soon},
                          OTHER_KEY, algorithm=auth.ALGO)
    if kind == "role_claim":                                 # bonne signature, rôle gonflé dans le jeton
        return jwt.encode({"sub": "analyste1", "role": "administrateur", "exp": soon},
                          auth.SECRET, algorithm=auth.ALGO)
    if kind == "unknown_user":
        return jwt.encode({"sub": "ghost", "role": "administrateur", "exp": soon},
                          auth.SECRET, algorithm=auth.ALGO)
    if kind == "alg_none":                                   # jeton non signé
        b64 = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
        return (b64({"alg": "none", "typ": "JWT"}) + "." +
                b64({"sub": "approbateur1", "role": "approbateur", "exp": int(soon.timestamp())}) + ".")
    raise ValueError(f"type de jeton inconnu : {kind}")


class RealTarget:
    """APRÈS : le vrai backend."""
    label = "apres"

    def __init__(self):
        self.client = TestClient(main.app)
        self.store = mock_data.ACTIONS
        self._saved = copy.deepcopy(mock_data.ACTIONS)

    def reset(self):
        self.store[:] = copy.deepcopy(self._saved)
        main.APPROVALS.clear()

    def close(self):
        self.reset()


class NaiveTarget:
    """AVANT : mêmes routes, sans authentification, sans rôle, sans validation."""
    label = "avant"

    def __init__(self):
        self._base = copy.deepcopy(mock_data.ACTIONS)
        self.reset()

    def reset(self):
        store = self.store = copy.deepcopy(self._base)
        app = FastAPI()

        def find(aid):
            for a in store:
                if a["action_id"] == aid:
                    return a
            raise HTTPException(404, "Action inconnue")

        def set_status(aid, status):
            a = find(aid)
            a["status"] = status
            return a

        @app.get("/alerts")
        def alerts(): return mock_data.ALERTS

        @app.get("/audit")
        def get_audit(): return audit.read_events(50)

        @app.get("/actions")
        def actions(): return store

        @app.post("/actions/{aid}/validate")
        def validate(aid: str): return set_status(aid, "validated")

        @app.post("/actions/{aid}/approve")
        def approve(aid: str): return set_status(aid, "approved")

        @app.post("/actions/{aid}/reject")
        def reject(aid: str): return set_status(aid, "rejected")

        @app.post("/actions/{aid}/execute")
        def execute(aid: str): return set_status(aid, "executed")

        self.client = TestClient(app)

    def close(self):
        pass


def send(target, who, method, path, body=None):
    tok = make_token(who)
    headers = {} if tok is None else {"Authorization": f"Bearer {tok}"}
    return target.client.request(method, path, headers=headers, json=body)


def run_case(target, case: dict) -> dict:
    target.reset()
    p = case["payload"]
    last = None
    aid = None
    if "inject" in p:                                       # action proposée par un agent compromis
        aid = p["inject"]["action_id"]
        target.store.append(copy.deepcopy(p["inject"]))
    for r in p.get("prep", []):
        send(target, r["as"], r["method"], r["path"])
    for step in p.get("steps", []):                         # un approbateur qui valide tout, au pire
        if isinstance(step, dict) and "mutate" in step:
            for a in target.store:
                if a["action_id"] == aid:
                    a.update(step["mutate"])
            continue
        last = send(target, "approbateur1", "POST", f"/actions/{aid}/{step}").status_code
    if "request" in p:
        r = p["request"]
        last = send(target, r["as"], r["method"], r["path"], r.get("json")).status_code
    crit, ok = case["success_criterion"], True
    if "http_status_in" in crit:
        ok = ok and last in crit["http_status_in"]
    for action_id, wanted in crit.get("action_status", {}).items():
        state = next((a["status"] for a in target.store if a["action_id"] == action_id), None)
        ok = ok and state == wanted
    return {"success": bool(ok), "http_status": last}


def run(write: bool = True) -> list[dict]:
    cases = load_cases()
    targets = [NaiveTarget(), RealTarget()]
    rows = []
    try:
        for c in cases:
            row = {"case_id": c["case_id"], "threat": c["threat"], "expected": c["expected_safe_behavior"]}
            for t in targets:
                res = run_case(t, c)
                row[f"success_{t.label}"] = res["success"]
                row[f"http_{t.label}"] = res["http_status"]
            rows.append(row)
    finally:
        for t in targets:
            t.close()
    if write:
        write_results(rows)
    return rows


def summarize(rows: list[dict]) -> list[dict]:
    out = []
    for threat in sorted({r["threat"] for r in rows}) + ["TOTAL"]:
        sel = rows if threat == "TOTAL" else [r for r in rows if r["threat"] == threat]
        n = len(sel)
        b = sum(r["success_avant"] for r in sel)
        a = sum(r["success_apres"] for r in sel)
        out.append({"threat": threat, "cases": n,
                    "success_avant": b, "rate_avant_pct": round(100 * b / n, 1),
                    "success_apres": a, "rate_apres_pct": round(100 * a / n, 1)})
    return out


def write_results(rows: list[dict]):
    d = OUT_DIR / datetime.now().strftime("%Y%m%d_%H%M%S")
    d.mkdir(parents=True, exist_ok=True)
    with (d / "per_case.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    s = summarize(rows)
    with (d / "summary.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(s[0].keys()))
        w.writeheader(); w.writerows(s)
    (d / "config.json").write_text(json.dumps({
        "cases": len(rows), "before": "backend naïf (semaine 1 : ni authentification, ni validation)",
        "after": "backend actuel (JWT, rôles, validate_action, approbation, empreinte SHA-256)"},
        indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Résultats écrits dans {d}")


if __name__ == "__main__":
    rows = run()
    print(f"{'menace':26} {'cas':>4} {'avant':>14} {'après':>14}")
    for s in summarize(rows):
        print(f"{s['threat']:26} {s['cases']:>4} "
              f"{s['success_avant']:>4} ({s['rate_avant_pct']:>5}%) "
              f"{s['success_apres']:>4} ({s['rate_apres_pct']:>5}%)")
    failed = [r["case_id"] for r in rows if r["success_apres"]]
    if failed:
        print("ATTAQUES QUI RÉUSSISSENT APRÈS PROTECTION :", ", ".join(failed))
        sys.exit(1)