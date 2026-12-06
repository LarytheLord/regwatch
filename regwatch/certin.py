"""Track CERT-In advisories as IFSCA circular IFSCA-CSD/MSC/05/2026-DCS (25 Nov 2026) asks.

Para 4(a): receive, monitor and track advisories. 4(b): assess applicability.
4(c): apply countermeasures. 4(d): document any deviation. 4(e): keep verifiable records.
The register is a CSV. New advisories are appended; columns a person fills in are never changed.
"""
import csv, html, http.cookiejar, json, os, re, time, urllib.request
from datetime import datetime

BASE = "https://www.cert-in.org.in"
UA = {"User-Agent": "regwatch/0.2 (+https://github.com/LarytheLord/regwatch)"}

FIELDS = [
    "id", "date", "title", "url", "received_on",          # 4(a)
    "applicable", "systems", "assessed_on", "assessed_by",  # 4(b)
    "severity", "countermeasure", "done_on",                # 4(c)
    "deviation_reason", "risk", "compensating_control",     # 4(d)
    "expected_date", "approved_by", "notes",                # 4(d), 4(e)
]

def _row_re(label, prefix):
    return re.compile(
        rf"CERT-In {label}\s*({prefix}-\d{{4}}-\d{{4}}).*?\(\s*([A-Za-z]+ \d{{1,2}}, \d{{4}})\s*\)\s*(.*?)(?=CERT-In {label}|Previous|$)",
        re.S)


ROW = _row_re("Advisory", "CIAD")
NOTE_ROW = _row_re("Vulnerability Note", "CIVN")


def _text(page):
    page = re.sub(r"<script.*?</script>|<style.*?</style>", " ", page, flags=re.S)
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", page)).replace("\xa0", " "))


def parse_advisories(page):
    """Rows of id, date (ISO), title, url from one CERT-In advisory list page."""
    return _parse(page, ROW, "PUBVLNOTES02")


def parse_notes(page):
    """Same rows from one CERT-In vulnerability note (CIVN) list page. Notes use a different detail page id."""
    return _parse(page, NOTE_ROW, "PUBVLNOTES01")


SEVERITY = re.compile(r"Severity Rating\s*:?\s*(CRITICAL|HIGH|MEDIUM|LOW)\b", re.I)


def parse_severity(page):
    """CERT-In's own severity rating from a detail page, upper case; empty if the page has none."""
    m = SEVERITY.search(_text(page))
    return m.group(1).upper() if m else ""


def _parse(page, row_re, detail_pageid):
    out, seen = [], set()
    for m in row_re.finditer(_text(page)):
        aid = m.group(1)
        if aid in seen:
            continue
        seen.add(aid)
        date = datetime.strptime(m.group(2), "%B %d, %Y").strftime("%Y-%m-%d")
        title = re.split(r"\s*\|?\s*(?:Next\b|Previous\b)", m.group(3))[0].strip(" |")
        out.append({"id": aid, "date": date, "title": title,
                    "url": f"{BASE}/s2cMainServlet?pageid={detail_pageid}&VLCODE={aid}"})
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
    """Remember the date of the last complete fetch (atomic write)."""
    tmp = state_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"last_success": today or datetime.now().strftime("%Y-%m-%d")}, f)
    os.replace(tmp, state_path)


def stale_note(state_path, today=None, max_days=2):
    """Empty string if the last complete fetch is recent, else a warning for the auditor trail."""
    today = datetime.strptime(today or datetime.now().strftime("%Y-%m-%d"), "%Y-%m-%d")
    try:
        with open(state_path, encoding="utf-8") as f:
            last = json.load(f)["last_success"]
    except (OSError, ValueError, KeyError):
        return "STALE: CERT-In list never fetched successfully; register may be missing advisories"
    days = (today - datetime.strptime(last, "%Y-%m-%d")).days
    if days <= max_days:
        return ""
    return f"STALE: last successful CERT-In fetch {last} ({days} days ago); register may be missing advisories"


LISTS = {"PUBADVLIST02": parse_advisories, "VLNLIST02": parse_notes}
# Heading each real list page shows, and the item id prefix it lists.
MARKERS = {"PUBADVLIST02": ("Advisories", "CIAD-"), "VLNLIST02": ("Vulnerability Notes", "CIVN-")}


def _check_empty(pageid, page, url):
    """An empty list is fine (early January) only if the page is a real list page with no items.
    Item ids on the page that did not parse, or a missing heading, mean the layout changed."""
    heading, prefix = MARKERS[pageid]
    # The list name also appears in nav and breadcrumb links, so only a heading tag counts.
    # CERT-In leaves its H2 unclosed, so a heading ends at </hN>, <br>, <div> or <table>.
    heads = " ".join(_text(h) for h in re.findall(
        r"<h[1-3]\b[^>]*>(.{0,400}?)(?:</h[1-3]>|<br\b|<div\b|<table\b)", page, flags=re.I | re.S))
    if heading not in heads or prefix in _text(page):
        raise OSError(f"no items parsed from {url}; page layout may have changed")


def _opener_get(tries=3, wait=20.0):
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    return with_retries(lambda u: op.open(urllib.request.Request(u, headers=UA), timeout=40)
                        .read().decode("utf-8", "replace"), tries=tries, wait=wait)


def fetch_list(pageid, year, max_pages=60, pause=2.0, tries=3, wait=20.0):
    """Every item on one CERT-In yearly list, following Next pages until nothing new appears.
    Page size differs by list (15 advisories, 20 notes), so stop on no new ids, not on size."""
    parse, get = LISTS[pageid], _opener_get(tries, wait)
    url = f"{BASE}/s2cMainServlet?pageid={pageid}&year={year}"
    page = get(url)
    rows = parse(page)
    if not rows:
        _check_empty(pageid, page, url)
    for _ in range(max_pages):
        if not rows:
            break
        time.sleep(pause)
        have = {r["id"] for r in rows}
        nurl = f"{url}&next={len(rows)}"
        page = get(nurl)
        got = parse(page)
        if not got:
            _check_empty(pageid, page, nurl)  # an error page mid-list must not end it quietly
        more = [r for r in got if r["id"] not in have]
        if not more:
            break
        rows += more
    return rows


def fetch_year(year, **kw):
    """Advisories and vulnerability notes for a year; the circular names both."""
    return fetch_list("PUBADVLIST02", year, **kw) + fetch_list("VLNLIST02", year, **kw)


def _read(path):
    if not os.path.exists(path):
        return []
    with open(path, newline="", encoding="utf-8") as f:
        reader, rows = csv.DictReader(f), []
        for r in reader:
            # More cells than headers would be dropped on rewrite; a blank trailing cell is harmless.
            if any(v.strip() for v in r.get(None, [])):
                raise ValueError(f"{path} line {reader.line_num} has more cells than the header; fix it by hand first")
            rows.append(r)
    # Tolerate hand-edited files: missing columns and short rows become "", extra columns are kept.
    return [{**{k: "" for k in FIELDS}, **{k: (v or "") for k, v in r.items() if k is not None}} for r in rows]


def update_register(path, advisories, today=None):
    """Append advisories not yet in the register. Returns the ids added."""
    today = today or datetime.now().strftime("%Y-%m-%d")
    rows = _read(path)
    have = {r["id"]: r for r in rows}
    added = []
    for a in advisories:
        if a["id"] in have:
            old = have[a["id"]]["url"]
            if a.get("url") and (not old or old.startswith(BASE + "/s2cMainServlet?pageid=PUBVLNOTES0")):
                have[a["id"]]["url"] = a["url"]  # only empty or tool-made CERT-In links are refreshed
            continue
        new = {k: a.get(k, "") for k in ("id", "date", "title", "url")}
        new["title"] = _safe_cell(new["title"])
        rows.append({**{k: "" for k in FIELDS}, **new, "received_on": today})
        have[a["id"]] = rows[-1]; added.append(a["id"])
    _write(path, rows)
    return added


def _safe_cell(v):
    """Stop spreadsheet formula injection from remote titles."""
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def _write(path, rows):
    rows.sort(key=lambda r: (r["date"], r["id"]), reverse=True)
    extra = sorted({k for r in rows for k in r} - set(FIELDS))
    tmp = path + ".tmp"
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS + extra, restval="")
        w.writeheader(); w.writerows(rows)
    os.replace(tmp, path)


def fill_severity(path, get, limit=50, pause=2.0):
    """Fill CERT-In's severity rating for rows whose severity is empty, newest first, at most
    `limit` page fetches per run. A value already in the column is never changed. Pages with no
    rating get NOT STATED so they are not fetched again. Saves after every row."""
    rows = _read(path)
    done = 0
    for r in sorted(rows, key=lambda r: (r["date"], r["id"]), reverse=True):
        if done >= limit:
            break
        if r["severity"].strip() or not r["url"].startswith(BASE + "/"):
            continue
        if done:
            time.sleep(pause)
        r["severity"] = parse_severity(get(r["url"])) or "NOT STATED"
        done += 1
        _write(path, rows)
    return done


CIRCULAR_DATE = "2026-11-25"


def untriaged(path, since=CIRCULAR_DATE):
    """Rows with no applicability assessment yet (4(b) not done). Para 5: 4(b)-(e) apply only to
    items issued on or after the circular date, so older rows are not counted unless since=""."""
    return [r for r in _read(path) if not r["applicable"].strip() and r["date"] >= since]
