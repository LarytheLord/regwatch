# RegWatch

Small tools that turn new IFSC (GIFT City) regulatory duties into working records.

## certin: CERT-In advisory register

IFSCA circular IFSCA-CSD/MSC/05/2026-DCS (25 Nov 2026) requires every regulated entity
in the IFSC to track CERT-In advisories and keep verifiable records of what it did about
each one. The tracking mechanism (para 4(a)) must be in place within 30 days, that is by
25 Dec 2026.

    python3 -m regwatch certin --year 2026 --register certin_register.csv

- Pulls both lists the circular names for the year: advisories (CIAD) and vulnerability
  notes (CIVN). Read-only, 2 s between pages. For 2026 that is 62 advisories and 580 notes.
- Appends advisories not yet in the register, stamped with the date received.
- Never changes a row a person has filled in.
- Fills the `severity` column with CERT-In's own rating (CRITICAL, HIGH, ...) from each
  item's detail page, newest first, up to 50 pages a run (`--severity N`, 0 to skip). A value
  already in the column is never changed; pages with no rating get `NOT STATED`.
  Para 4(c) gives critical and high items the highest priority.
- Prints how many still have no applicability assessment.
- Retries each page 3 times. If CERT-In still does not answer, it changes nothing,
  prints `FETCH FAILED` and a `STALE:` line with the date of the last good fetch, and
  exits with code 2. Pass `--max-age-days` to set when a fetch counts as stale (default 2).

Run it daily, for example from cron, and treat exit code 2 as an alert:

    0 9 * * * cd /path/to/regwatch && python3 -m regwatch certin >> regwatch.log 2>&1

| Circular para | Register columns |
|---|---|
| 4(a) receive and track | id, date, title, url, received_on |
| 4(b) assess applicability | applicable, systems, assessed_on, assessed_by |
| 4(c) countermeasures | severity, countermeasure, done_on |
| 4(d) deviations | deviation_reason, risk, compensating_control, expected_date, approved_by |
| 4(e) records | the CSV itself, plus notes |

Para 5: duties 4(b) to 4(e) apply only to items CERT-In issued on or after 25 Nov 2026.
Older rows can stay unassessed. Para 6 allows a group-level arrangement if these records
stay with the regulated entity.

Not legal advice; read the circular itself.

Tests: `python3 -m unittest discover -s tests` (offline, uses a saved page).

Python 3.9+, standard library only. MIT licence.
