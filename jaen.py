"""Jay OSINT backend. pip install fastapi uvicorn httpx python-multipart
uvicorn app:app --port 8000"""
import asyncio, json, os, re, tempfile, time, uuid
from pathlib import Path
from typing import Any, AsyncIterator

import httpx
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import StreamingResponse

KEY = os.environ.get("INDICIA_KEY", "in_FuQsghIbXMiknVVlgEZluJgMrbbuFCTUBskYuoBqkUYmyWMTIMSsdPRiCJMHKzle")
BASE = "https://api.indicia.app"
CONC = int(os.environ.get("MAX_CONCURRENCY", "4"))
TIMEOUT = float(os.environ.get("REQUEST_TIMEOUT", "180"))

app = FastAPI()
HEADERS = {"x-api-key": KEY, "accept": "application/json, text/event-stream"}

# ---------------------------------------------------------------- detection
PATS = [
    ("email",    r"^[^@\s]+@[^@\s]+\.[a-z]{2,}$"),
    ("evm",      r"^0x[a-f0-9]{40}$"),
    ("btc",      r"^(bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$"),
    ("hash",     r"^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$"),
    ("bssid",    r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$"),
    ("ipv6",     r"^([0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}$"),
    ("ipv4",     r"^(\d{1,3}\.){3}\d{1,3}$"),
    ("coords",   r"^-?\d{1,3}(\.\d+)?\s*,\s*-?\d{1,3}(\.\d+)?$"),
    ("url",      r"^https?://\S+$"),
    ("cve",      r"^CVE-\d{4}-\d{4,7}$"),
    ("phone",    r"^\+?\d[\d\s().-]{6,18}\d$"),
    ("domain",   r"^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24}$"),
    ("address",  r"^\d+\s+\S+.*,\s*\S+"),
    ("person",   r"^[A-Z][a-z'\u2019-]+(\s+[A-Z][a-z'\u2019.-]+){1,3}$"),
    ("username", r"^@?[a-z0-9._-]{2,32}$"),
]

def detect(raw: str) -> str:
    v = raw.strip()
    if not v:
        raise HTTPException(422, "empty identifier")
    for kind, pat in PATS:
        if re.match(pat, v, re.I):
            if kind == "ipv4" and any(int(o) > 255 for o in v.split(".")):
                continue
            if kind == "phone" and len(re.sub(r"\D", "", v)) < 7:
                continue
            return kind
    return "unknown"

# ---------------------------------------------------------------- sources
def q(i, c): return {"query": i}
def qe(i, c): return {"query": i, "enhanced": True}

S: dict[str, tuple[str, str, Any, bool]] = {}
def s(sid, path, label, build=q, stream=False):
    S[sid] = (path, label, build, stream)

s("email", "/v1/search/intelligence/email", "Email search", qe)
s("gmail", "/v1/search/intelligence/gmail", "Gmail", lambda i, c: {"email": i})
s("person", "/v1/search/intelligence/person", "Person",
  lambda i, c: {"name": i, "allowMissingFirstName": True, "city": "", "state": "", "enhanced": True})
s("address", "/v1/search/intelligence/address", "Address", lambda i, c: c["address"])
s("phone", "/v1/search/intelligence/phone", "Phone", qe)
s("seon", "/v1/search/intelligence/seon", "Seon", lambda i, c: {"query": i, "type": c["seon_type"]})
s("hudsonrock", "/v1/search/intelligence/hudsonrock", "Hudson Rock",
  lambda i, c: {"query": i, "type": c["hr_type"]})
s("webdbs", "/v1/search/intelligence/web-dbs", "Breach DBs", lambda i, c: {
    "query": i, "services": ["leakcheck", "intelx", "snusbase", "horus", "cloudsint"],
    "cloudsintType": "any", "horusType": c["horus_type"], "intelxType": c["intelx_type"],
    "leakCheckType": "auto", "snusbaseType": c["snusbase_type"]})
s("vt_intel", "/v1/search/intelligence/virustotal", "VirusTotal",
  lambda i, c: {"entity": c["vt_entity"], "query": i})
s("horus", "/v1/search/intelligence/horus-stealer", "Stealer logs", lambda i, c: {
    "query": i, "cursor": "", "dateFrom": "", "dateTo": "", "field": "all", "limit": 25, "page": 1})
s("horus_socials", "/v1/search/intelligence/horus-stealer-socials", "Stealer socials",
  lambda i, c: {"cursor": "", "ip": "", "limit": 25, "offset": 0, "pcKey": "",
                "platform": "", "q": i, "strict": True})
s("forums", "/v1/search/intelligence/horus-forums", "Forums", lambda i, c: {
    "author": "", "cursor": "", "dateFrom": "", "dateTo": "", "forum": "",
    "ignoreCasing": True, "limit": 25, "offset": 0, "query": i})
s("ransomware", "/v1/search/intelligence/ransomware", "Ransomware", q)
s("cve", "/v1/search/intelligence/cve", "CVE / KEV", q)
s("urlscan_i", "/v1/search/intelligence/urlscan", "URLScan", q)
s("wayback_i", "/v1/search/intelligence/wayback", "Wayback",
  lambda i, c: {"url": i, "from": "", "to": "", "timestamp": "", "limit": 25})
s("wifi", "/v1/search/intelligence/wifi-network-map", "Wi-Fi map", q)
s("bssid", "/v1/search/intelligence/location-to-bssid", "Location to BSSID", q)

s("username_all", "/v2/search/socials/username", "Username sweep", q, True)
s("github", "/v1/search/socials/github", "GitHub", q, True)
s("tiktok", "/v1/search/socials/tiktok", "TikTok", lambda i, c: {"query": i, "type": "username"})
s("roblox", "/v1/search/socials/roblox", "Roblox",
  lambda i, c: {"query": i, "type": "uname", "fields": []})
s("instagram", "/v1/search/socials/instagram", "Instagram", lambda i, c: {"query": i, "cookie": ""})
s("steam", "/v1/search/socials/steam", "Steam", q)
s("reddit", "/v1/search/socials/reddit", "Reddit",
  lambda i, c: {"author": i, "type": "comments", "before": 0, "limit": 25, "subreddit": ""})
s("telegram", "/v1/search/socials/telegram", "Telegram", lambda i, c: {
    "chatId": "", "chatTitle": "", "cursor": "", "dateFrom": "", "dateTo": "", "domain": "",
    "hasMedia": True, "limit": 25, "offset": 0, "query": i, "sortOrder": "asc", "username": i})
s("discord", "/v1/search/socials/discord", "Discord", lambda i, c: {"query": i, "fields": []})
s("epic", "/v1/search/socials/epic", "Epic", q)
s("playstation", "/v1/search/socials/playstation", "PlayStation", q)
s("linkedin", "/v1/search/socials/linkedin", "LinkedIn",
  lambda i, c: {"email": i, "displayName": ""})

s("ipinfo", "/v1/search/infrastructure/ipinfo", "IP intel", q)
s("dns", "/v1/search/infrastructure/dns", "DNS", q)
s("shodan", "/v1/search/infrastructure/shodan", "Shodan", q)
s("whois", "/v1/search/infrastructure/whois", "Whois", q)
s("certificates", "/v1/search/infrastructure/certificates", "Certificates", q)
s("reverse_ip", "/v1/search/infrastructure/reverse-ip", "Reverse IP", q)
s("leakix", "/v1/search/infrastructure/leakix", "LeakIX", q)
s("dronebl", "/v1/search/infrastructure/dronebl", "DroneBL", q)
s("onion", "/v1/search/infrastructure/onion-lookup", "Onion", q)
s("analytics", "/v1/search/infrastructure/analytics-ids", "Analytics IDs", q)
s("shared_ids", "/v1/search/infrastructure/shared-ids", "Shared IDs", q)
s("cloud", "/v1/search/infrastructure/cloud-storage", "Cloud storage", q)
s("ai_infra", "/v1/search/infrastructure/ai-infra", "AI infra",
  lambda i, c: {"preset": "chat_ui", "scope": i})
s("celltower", "/v1/search/infrastructure/celltower", "Cell tower", lambda i, c: c["cell"])
s("vt_infra", "/v1/search/infrastructure/virustotal", "VT content", lambda i, c: {"content": i})

s("crypto", "/v1/tools/crypto", "Crypto", lambda i, c: {"address": i, "chainabuse": True, "network": c["network"]})
s("appstore", "/v1/tools/appstore", "App store", lambda i, c: {"query": i, "store": "apple"})
s("unified", "/v1/search/unified", "Unified",
  lambda i, c: {"query": i, "type": c["api_type"], "usIntel": True})

s("geolocation", "/v1/search/intelligence/geolocation", "Geolocation", lambda i, c: {}, True)
s("facial", "/v1/search/intelligence/facial", "Reverse face", lambda i, c: {}, True)

PLANS = {
    "email": ["email", "gmail", "seon", "hudsonrock", "webdbs", "linkedin", "unified"],
    "phone": ["phone", "seon", "webdbs", "unified"],
    "person": ["person", "unified"],
    "address": ["address", "unified"],
    "username": ["username_all", "github", "tiktok", "roblox", "instagram", "steam",
                 "reddit", "telegram", "discord", "epic", "playstation", "unified"],
    "domain": ["whois", "dns", "certificates", "shodan", "urlscan_i", "wayback_i", "vt_intel",
               "analytics", "shared_ids", "cloud", "onion", "hudsonrock", "webdbs", "unified"],
    "url": ["urlscan_i", "wayback_i", "vt_intel", "unified"],
    "ipv4": ["ipinfo", "shodan", "reverse_ip", "dronebl", "leakix", "vt_intel", "unified"],
    "ipv6": ["ipinfo", "shodan", "reverse_ip", "leakix", "unified"],
    "hash": ["vt_intel", "vt_infra", "unified"],
    "btc": ["crypto"], "evm": ["crypto"],
    "bssid": ["wifi", "bssid"], "coords": ["bssid", "wifi"],
    "cve": ["cve", "ransomware"], "unknown": ["unified"],
}

VT_ENTITY = {"domain": "domains", "ipv4": "ip_addresses", "ipv6": "ip_addresses",
             "url": "urls", "hash": "files"}
API_TYPE = {"email": "email", "phone": "phone", "domain": "domain", "ipv4": "ip", "ipv6": "ip",
            "username": "username", "url": "url", "btc": "crypto", "evm": "crypto",
            "hash": "hash", "person": "name", "address": "address"}

def context(ident: str, kind: str) -> dict:
    c = {"api_type": API_TYPE.get(kind, "domain"), "vt_entity": VT_ENTITY.get(kind, "domains"),
         "seon_type": kind if kind in ("email", "phone") else "bin",
         "hr_type": "email" if kind == "email" else "domain",
         "horus_type": "email" if kind == "email" else "domain",
         "intelx_type": "email" if kind == "email" else "domain",
         "snusbase_type": "_email" if kind == "email" else "_domain",
         "network": "bitcoin" if kind == "btc" else "ethereum",
         "cell": {"cellId": 0, "mcc": 0, "mnc": 0, "tacId": 0, "maxResults": 10}}
    if kind == "address":
        p = [x.strip() for x in ident.split(",")]
        c["address"] = {"address1": p[0], "city": p[1] if len(p) > 1 else "",
                        "state": p[2] if len(p) > 2 else "",
                        "zip": re.sub(r"\D", "", p[3]) if len(p) > 3 else "",
                        "address2": "", "enhanced": True}
    return c

# ---------------------------------------------------------------- runs
RUNS: dict[str, dict] = {}
SEM = asyncio.Semaphore(CONC)

def emit(run, event, data):
    run["events"].append((event, data))
    run["queue"].put_nowait(True)

def sse(event, data):
    return f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"

async def upstream(resp) -> AsyncIterator[tuple[str, str]]:
    ev, buf = "message", []
    async for line in resp.aiter_lines():
        if line.startswith("event:"):
            ev = line[6:].strip()
        elif line.startswith("data:"):
            buf.append(line[5:].strip())
        elif not line and buf:
            yield ev, "\n".join(buf)
            ev, buf = "message", []
    if buf:
        yield ev, "\n".join(buf)

async def call(client, run, sid, ctx):
    path, label, build, stream = S[sid]
    url = BASE + path
    try:
        async with SEM:
            emit(run, "source_start", {"id": sid, "label": label})
            if sid in ("geolocation", "facial"):
                f = Path(run["file"])
                data = {"model": "default", "locationHint": ""} if sid == "geolocation" else {}
                req = client.build_request("POST", url, headers=HEADERS, data=data,
                                           files={"media": (f.name, f.read_bytes(), "application/octet-stream")})
            else:
                req = client.build_request("POST", url, headers=HEADERS, json=build(run["identifier"], ctx))
            async with await client.send(req, stream=True) as resp:
                if resp.status_code == 429:
                    await asyncio.sleep(2)
                    req = client.build_request("POST", url, headers=HEADERS,
                                               json=build(run["identifier"], ctx))
                    resp = await client.send(req, stream=True)
                if resp.status_code >= 400:
                    body = (await resp.aread()).decode("utf-8", "replace")[:600]
                    run["results"][sid] = {"error": body, "status": resp.status_code}
                    emit(run, "source_error", {"id": sid, "label": label,
                                               "status": resp.status_code, "error": body})
                    return
                if stream or "event-stream" in resp.headers.get("content-type", ""):
                    chunks = []
                    async for ev, data in upstream(resp):
                        try:
                            data = json.loads(data)
                        except json.JSONDecodeError:
                            pass
                        chunks.append({"event": ev, "data": data})
                        emit(run, "chunk", {"id": sid, "label": label, "event": ev, "data": data})
                    run["results"][sid] = {"stream": chunks}
                else:
                    data = await resp.json()
                    run["results"][sid] = data
                    emit(run, "source_done", {"id": sid, "label": label, "data": data})
    except httpx.TimeoutException:
        run["results"][sid] = {"error": "timeout"}
        emit(run, "source_error", {"id": sid, "label": label, "error": "timeout"})
    except Exception as e:
        run["results"][sid] = {"error": str(e)}
        emit(run, "source_error", {"id": sid, "label": label, "error": str(e)})
    finally:
        emit(run, "source_end", {"id": sid, "label": label})

async def execute(run):
    ctx = context(run["identifier"], run["type"])
    emit(run, "plan", {"identifier": run["identifier"], "type": run["type"],
                       "sources": [{"id": i, "label": S[i][1]} for i in run["plan"]]})
    async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=True,
                                 limits=httpx.Limits(max_connections=CONC * 2)) as client:
        await asyncio.gather(*(call(client, run, i, ctx) for i in run["plan"]))
    run["done"] = True
    emit(run, "done", {"sources": len(run["plan"])})

def make_run(ident, kind, ids=None, file=None):
    if len(RUNS) > 100:
        for k in sorted(RUNS, key=lambda k: RUNS[k]["t"])[:20]:
            RUNS.pop(k, None)
    rid = uuid.uuid4().hex
    RUNS[rid] = {"identifier": ident, "type": kind, "plan": ids or PLANS.get(kind, PLANS["unknown"]),
                 "events": [], "results": {}, "queue": asyncio.Queue(), "done": False,
                 "file": file, "t": time.time()}
    return rid

# ---------------------------------------------------------------- routes
@app.post("/api/search")
async def search(body: dict):
    ident = str(body.get("identifier", "")).strip()
    kind = detect(ident)
    rid = make_run(ident, kind, body.get("sources"))
    asyncio.create_task(execute(RUNS[rid]))
    return {"run_id": rid, "type": kind, "plan": RUNS[rid]["plan"]}

@app.post("/api/search/upload")
async def upload(file: UploadFile = File(...), hint: str = Form("")):
    tmp = Path(tempfile.mkstemp(suffix=Path(file.filename or "m.jpg").suffix)[1])
    tmp.write_bytes(await file.read())
    rid = make_run(file.filename or "media", "media", ["geolocation", "facial"], str(tmp))
    asyncio.create_task(execute(RUNS[rid]))
    return {"run_id": rid, "type": "media", "plan": RUNS[rid]["plan"]}

@app.get("/api/case/{rid}/stream")
async def stream(rid: str):
    run = RUNS.get(rid)
    if not run:
        raise HTTPException(404, "unknown run")

    async def gen():
        i = 0
        while True:
            while i < len(run["events"]):
                ev, data = run["events"][i]; i += 1
                yield sse(ev, data)
            if run["done"] and i >= len(run["events"]):
                break
            try:
                await asyncio.wait_for(run["queue"].get(), timeout=15)
            except asyncio.TimeoutError:
                yield ": ping\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

@app.get("/api/case/{rid}")
async def snapshot(rid: str):
    run = RUNS.get(rid)
    if not run:
        raise HTTPException(404, "unknown run")
    return {"identifier": run["identifier"], "type": run["type"],
            "finished": run["done"], "results": run["results"]}