"""Track CERT-In advisories as IFSCA circular IFSCA-CSD/MSC/05/2026-DCS (25 Nov 2026) asks.

Para 4(a): receive, monitor and track advisories. 4(b): assess applicability.
4(c): apply countermeasures. 4(d): document any deviation. 4(e): keep verifiable records.
The register is a CSV. New advisories are appended; rows a person filled in are never changed.
"""
import csv, html, http.cookiejar, json, os, re, time, urllib.request
from datetime import datetime

BASE = "https://www.cert-in.org.in"
UA = {"User-Agent": "Mozilla/5.0"}

FIELDS = [
    "id", "date", "title", "url", "received_on",          # 4(a)
    "applicable", "systems", "assessed_on", "assessed_by",  # 4(b)
    "severity", "countermeasure", "done_on",                # 4(c)
    "deviation_reason", "risk", "compensating_control",     # 4(d)
    "expected_date", "approved_by", "notes",                # 4(d), 4(e)
]

ROW = re.compile(
    r"CERT-In Advisory\s*(CIAD-\d{4}-\d{4}).*?\(\s*([A-Za-z]+ \d{1,2}, \d{4})\s*\)\s*(.*?)(?=CERT-In Advisory|Previous|$)",
    re.S)


def _text(page):
    page = re.sub(r"<script.*?</script>|<style.*?</style>", " ", page, flags=re.S)
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", page)).replace("\xa0", " "))


def parse_advisories(page):
    """Rows of id, date (ISO), title, url from one CERT-In advisory list page."""
    out, seen = [], set()
    for m in ROW.finditer(_text(page)):
        aid = m.group(1)
        if aid in seen:
            continue
        seen.add(aid)
        date = datetime.strptime(m.group(2), "%B %d, %Y").strftime("%Y-%m-%d")
        title = re.split(r"\s*\|?\s*(?:Next\b|Previous\b)", m.group(3))[0].strip(" |")
        out.append({"id": aid, "date": date, "title": title,
                    "url": f"{BASE}/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE={aid}"})
    return out


def with_retries(get, tries=3, wait=20.0):
    """Wrap get(url) so network errors are retried with a growing pause. Last error is raised."""
    def wrapped(url):
        for n in range(1, tries + 1):
            try:
                return get(url)
            except OSError:
                if n == tries:
                    raise
                time.sleep(wait * n)
    return wrapped


def record_success(state_path, today=None):
    """Remember the date of the last complete fetch."""
    with open(state_path, "w") as f:
        json.dump({"last_success": today or datetime.now().strftime("%Y-%m-%d")}, f)


def stale_note(state_path, today=None, max_days=2):
    """Empty string if the last complete fetch is recent, else a warning for the auditor trail."""
    today = datetime.strptime(today or datetime.now().strftime("%Y-%m-%d"), "%Y-%m-%d")
    try:
        with open(state_path) as f:
            last = json.load(f)["last_success"]
    except (OSError, ValueError, KeyError):
        return "STALE: CERT-In list never fetched successfully; register may be missing advisories"
    days = (today - datetime.strptime(last, "%Y-%m-%d")).days
    if days <= max_days:
        return ""
    return f"STALE: last successful CERT-In fetch {last} ({days} days ago); register may be missing advisories"


def fetch_year(year, max_pages=20, pause=2.0, tries=3, wait=20.0):
    """All advisories CERT-In lists for a year. Read-only; pages use a session cookie."""
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    get = with_retries(lambda u: op.open(urllib.request.Request(u, headers=UA), timeout=40)
                       .read().decode("utf-8", "replace"), tries=tries, wait=wait)
    rows = parse_advisories(get(f"{BASE}/s2cMainServlet?pageid=PUBADVLIST02&year={year}"))
    offset = len(rows)
    for _ in range(max_pages):
        if not rows or offset % 15:
            break
        time.sleep(pause)
        more = [r for r in parse_advisories(get(f"{BASE}/s2cMainServlet?pageid=PUBADVLIST02&year={year}&next={offset}"))
                if r["id"] not in {x["id"] for x in rows}]
        if not more:
            break
        rows += more
        offset += len(more)
    return rows


def _read(path):
    if not os.path.exists(path):
        return []
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def update_register(path, advisories, today=None):
    """Append advisories not yet in the register. Returns the ids added."""
    today = today or datetime.now().strftime("%Y-%m-%d")
    rows = _read(path)
    have = {r["id"] for r in rows}
    added = []
    for a in advisories:
        if a["id"] in have:
            continue
        rows.append({**{k: "" for k in FIELDS}, **{k: a.get(k, "") for k in ("id", "date", "title", "url")},
                     "received_on": today})
        have.add(a["id"]); added.append(a["id"])
    rows.sort(key=lambda r: (r["date"], r["id"]), reverse=True)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS); w.writeheader(); w.writerows(rows)
    return added


def untriaged(path):
    """Rows with no applicability assessment yet (4(b) not done)."""
    return [r for r in _read(path) if not r["applicable"].strip()]
