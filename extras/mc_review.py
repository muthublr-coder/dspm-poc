"""Read-only review of Mimecast configuration and domain DNS onboarding.
Sends only read requests. Prints and saves aggregates only (no secrets, no message data)."""
import os, sys, json, subprocess, re, csv, datetime as dt, collections
import requests
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pipe.config import OWN_DOMAINS          # also loads .env

BASE = os.environ.get("MIMECAST_BASE", "https://api.services.mimecast.com")
os.makedirs("out", mode=0o700, exist_ok=True)
now = dt.datetime.now(dt.timezone.utc)
iso = lambda t: t.strftime("%Y-%m-%dT%H:%M:%S+0000")

def token():
    r = requests.post(BASE + "/oauth/token", timeout=30, data={
        "client_id": os.environ["MIMECAST_CLIENT_ID"], "client_secret": os.environ["MIMECAST_CLIENT_SECRET"],
        "grant_type": "client_credentials"})
    r.raise_for_status()
    return r.json()["access_token"]

def find(o, key):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == key: yield v
            yield from find(v, key)
    elif isinstance(o, list):
        for x in o: yield from find(x, key)

def shape(j):
    out = {}
    d = j.get("data")
    if isinstance(d, list):
        out["items"] = len(d)
        keys = {k for x in d if isinstance(x, dict) for k, v in x.items() if isinstance(v, list)}
        for k in sorted(keys):
            out["list:" + k] = sum(len(x.get(k) or []) for x in d if isinstance(x, dict))
    if j.get("fail"):
        out["fail"] = [((f.get("errors") or [{}])[0].get("code", "?")) for f in j["fail"]][:3]
    return out

CALLS = [
 ("Account (packages, retention)", "/api/account/get-account", {"data": [{}]}, "Account | Dashboard | Read"),
 ("Internal domains", "/api/domain/get-internal-domain", {"data": [{}]}, "Domains | Read"),
 ("Directory sync connections", "/api/directory/get-connections", {"data": [{}]}, "Services | Directory Sync | Read"),
 ("Journaling service", "/api/journaling/get-service", {"data": [{}]}, "Services | Journaling | Read"),
 ("Email queues", "/api/email/get-email-queues", {"data": [{}]}, "Account | Dashboard | Read"),
 ("Audit events, last 7 days", "/api/audit/get-audit-events",
  {"data": [{"startDateTime": iso(now - dt.timedelta(days=7)), "endDateTime": iso(now)}], "meta": {"pagination": {"pageSize": 100}}},
  "Account | Logs | Read"),
 ("Blocked sender policies", "/api/policy/blockedsenders/get-policy", {"data": [{}]}, "Gateway | Policies | Read"),
 ("Anti-spoofing bypass policies", "/api/policy/antispoofing-bypass/get-policy", {"data": [{}]}, "Gateway | Policies | Read"),
 ("Address alteration policies", "/api/policy/address-alteration/get-policy", {"data": [{}]}, "Gateway | Policies | Read"),
]

def api_review():
    print("== Part 1: Mimecast configuration (read-only calls) ==")
    try:
        tok = token()
    except Exception as e:
        print("token failed:", type(e).__name__); return {"token": "failed"}
    H = {"Authorization": "Bearer " + tok, "Content-Type": "application/json", "Accept": "application/json"}
    res = {}
    for name, path, body, perm in CALLS:
        try:
            r = requests.post(BASE + path, headers=H, json=body, timeout=40)
        except Exception as e:
            print(f"  {name:34} ERROR {type(e).__name__}"); res[name] = {"status": "error"}; continue
        try: j = r.json()
        except Exception: j = {}
        txt = r.text.lower()
        if r.status_code in (401, 403) or "forbidden" in txt or "permission" in txt or "not licen" in txt:
            v = "NO ACCESS (needs " + perm + ")"; info = {}
        elif r.status_code == 404:
            v = "path not found"; info = {}
        elif r.status_code == 200 and not j.get("fail"):
            v = "OK"; info = shape(j)
            if path.endswith("get-account"):
                info["packages"] = sorted({str(p.get("name", p)) if isinstance(p, dict) else str(p) for ps in find(j, "packages") for p in (ps if isinstance(ps, list) else [])})[:30]
                for k in ("maxRetention", "retentionDays"):
                    vals = list(find(j, k)); 
                    if vals: info[k] = vals[0]
            if path.endswith("get-internal-domain"):
                doms = [x for x in find(j, "data") for x in (x if isinstance(x, list) else [])]
                info["domains"] = len(doms)
                info["send_only"] = sum(1 for x in doms if isinstance(x, dict) and x.get("sendOnly"))
            if path.endswith("get-audit-events"):
                cats = collections.Counter(str(x) for x in find(j, "category"))
                info["top_categories"] = dict(cats.most_common(8))
        else:
            v = f"HTTP {r.status_code}, request needs adjusting"; info = {}
        print(f"  {name:34} {v}" + (f" | {info}" if info else ""))
        res[name] = {"verdict": v, **info}
    return res

def dig(rtype, name):
    try:
        p = subprocess.run(["dig", "+short", "+time=3", "+tries=1", rtype, name], capture_output=True, text=True, timeout=15)
        return [l.strip() for l in p.stdout.splitlines() if l.strip()]
    except Exception:
        return None

def dns_review():
    print("\n== Part 2: DNS onboarding check (public DNS only) ==")
    rows = []
    for d in sorted(OWN_DOMAINS):
        if d.endswith(".onmicrosoft.com") or d.startswith("journal."):
            rows.append([d, "skipped", "", "", "", "", ""]); continue
        mx = dig("MX", d)
        if mx is None:
            print("  dig is not installed: sudo apt-get install -y dnsutils"); return {}
        hosts = [m.split()[-1].rstrip(".").lower() for m in mx if m.split()]
        mc = "yes" if any("mimecast" in h for h in hosts) else ("no MX" if not hosts else "no")
        txt = [t.strip('"') for t in dig("TXT", d)]
        spf = next((t.replace('" "', "") for t in txt if t.lower().startswith("v=spf1")), "")
        spf_mc = "yes" if "mimecast" in spf.lower() else ("no SPF" if not spf else "no")
        m = re.search(r"\s([~\-?+]?all)\s*$", spf)
        spf_all = m.group(1) if m else ("-" if not spf else "none")
        dm = " ".join(t for t in dig("TXT", "_dmarc." + d))
        p = re.search(r"p=(\w+)", dm)
        dmarc = p.group(1).lower() if p else "missing"
        rows.append([d, mc, ", ".join(hosts[:2]), spf_mc, spf_all, dmarc, "yes" if "rua=" in dm else "no"])
    print(f"  {'domain':42} {'MX via Mimecast':16} {'SPF has Mimecast':17} {'SPF end':8} {'DMARC':11}")
    for r in rows:
        print(f"  {r[0]:42} {r[1]:16} {r[3]:17} {r[4]:8} {r[5]:11}")
    stamp = now.strftime("%Y%m%d_%H%M%S")
    fd = os.open(f"out/onboarding_dns_{stamp}.csv", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", newline="") as f:
        w = csv.writer(f); w.writerow(["domain", "mx_via_mimecast", "mx_hosts", "spf_has_mimecast", "spf_all", "dmarc_policy", "dmarc_reports"]); w.writerows(rows)
    chk = [r for r in rows if r[1] != "skipped"]
    C = collections.Counter
    return {"domains_checked": len(chk), "mx_via_mimecast": C(r[1] for r in chk), "spf_has_mimecast": C(r[3] for r in chk),
            "spf_ending": C(r[4] for r in chk), "dmarc_policy": C(r[5] for r in chk), "dmarc_reports": C(r[6] for r in chk)}

if __name__ == "__main__":
    summary = {"api": api_review(), "dns": dns_review()}
    summary = json.loads(json.dumps(summary, default=dict))
    stamp = now.strftime("%Y%m%d_%H%M%S")
    path = f"out/mimecast_config_summary_{stamp}.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f: json.dump(summary, f, indent=1)
    print("\nsummary saved:", path)
    if "--ask-llm" in sys.argv:
        from pipe import llm
        msgs = [{"role": "system", "content": "You review an email-security configuration summary (counts only). List gaps and risks, then recommendations, as short bullets. Do not invent facts that are not in the summary."},
                {"role": "user", "content": json.dumps(summary)}]
        try: print("\n== LLM review ==\n" + llm.llm_fn(msgs))
        except Exception as e: print("LLM review skipped:", type(e).__name__)
