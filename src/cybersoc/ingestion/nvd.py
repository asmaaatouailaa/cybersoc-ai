import json, os, re, time
from datetime import datetime, timedelta
from pathlib import Path

import requests
from dotenv import load_dotenv

load_dotenv()
URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEY = os.environ.get("NVD_API_KEY", "").strip()
HEADERS = {"apiKey": KEY} if KEY else {}
PAUSE = 1.0 if KEY else 6.5          # NVD rate limits (higher with a key)
OUT_DIR = Path("data/raw/nvd")
START, STOP = datetime(2023, 1, 1), datetime(2026, 1, 1)   # 2023-2025
WINDOW_DAYS = 100                    # NVD allows at most 120 days per request

def get(params):
    last = ""
    for attempt in range(6):
        try:
            r = requests.get(URL, params=params, headers=HEADERS, timeout=120)
        except requests.RequestException as ex:
            last = str(ex)
            time.sleep(10 * (attempt + 1))
            continue
        if r.status_code == 200:
            return r.json()
        last = f"HTTP {r.status_code} {r.text[:150]}"
        if r.status_code in (403, 429, 500, 502, 503, 504):
            time.sleep(10 * (attempt + 1))
            continue
        r.raise_for_status()
    raise RuntimeError("giving up after retries: " + last)

def slim(item):
    c = item["cve"]
    desc = next((d["value"] for d in c.get("descriptions", [])
                 if d.get("lang") == "en"), "")
    cvss = None
    for k in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        ms = c.get("metrics", {}).get(k)
        if ms:
            m = ms[0]
            d = m.get("cvssData", {})
            cvss = {"version": d.get("version"), "score": d.get("baseScore"),
                    "severity": d.get("baseSeverity") or m.get("baseSeverity"),
                    "vector": d.get("vectorString")}
            break
    cwes = sorted({w["value"] for wk in c.get("weaknesses", [])
                   for w in wk.get("description", [])
                   if re.fullmatch(r"CWE-\d+", w.get("value", ""))})
    return {"cve_id": c["id"], "description": desc,
            "published": c.get("published"), "last_modified": c.get("lastModified"),
            "status": c.get("vulnStatus"), "cvss": cvss, "cwes": cwes,
            "source": "NVD API 2.0"}

def windows():
    s = START
    while s < STOP:
        e = min(s + timedelta(days=WINDOW_DAYS), STOP)
        yield s, e
        s = e

def main():
    if not KEY:
        print("WARNING: no NVD_API_KEY found in .env, this will be very slow")
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    grand = 0
    for s, e in windows():
        final = OUT_DIR / f"cves_{s:%Y-%m-%d}_{e:%Y-%m-%d}.jsonl"
        if final.exists():
            n = sum(1 for _ in open(final, encoding="utf-8"))
            print(f"skip {final.name} ({n} already done)")
            grand += n
            continue
        tmp = final.with_suffix(".tmp")
        start_idx, total, n = 0, None, 0
        with open(tmp, "w", encoding="utf-8") as out:
            while total is None or start_idx < total:
                data = get({
                    "pubStartDate": f"{s:%Y-%m-%dT%H:%M:%S}.000",
                    "pubEndDate": f"{(e - timedelta(seconds=1)):%Y-%m-%dT%H:%M:%S}.999",
                    "resultsPerPage": 2000,
                    "startIndex": start_idx,
                })
                total = data["totalResults"]
                for item in data["vulnerabilities"]:
                    out.write(json.dumps(slim(item)) + "\n")
                    n += 1
                start_idx += data["resultsPerPage"]
                time.sleep(PAUSE)
        tmp.rename(final)
        print(f"{final.name}: {n} CVEs (NVD says {total})")
        grand += n
    print(f"TOTAL: {grand} CVEs")

if __name__ == "__main__":
    main()