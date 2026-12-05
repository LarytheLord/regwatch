"""python3 -m regwatch certin [--year 2026] [--register register.csv]

Pulls CERT-In advisories, appends new ones to the register, prints what still
needs an applicability assessment.
"""
import argparse, datetime, http.client, sys
from regwatch.certin import fetch_year, update_register, untriaged, record_success, stale_note, fill_severity, _opener_get


def main(argv=None):
    p = argparse.ArgumentParser(prog="regwatch")
    p.add_argument("source", choices=["certin"])
    p.add_argument("--year", type=int, default=datetime.date.today().year)
    p.add_argument("--register", default="certin_register.csv")
    p.add_argument("--state", default="certin_state.json")
    p.add_argument("--max-age-days", type=int, default=2)
    p.add_argument("--severity", type=int, default=50, metavar="N",
                   help="fetch CERT-In severity for up to N unrated rows this run (0 = skip)")
    a = p.parse_args(argv)
    try:
        advisories = fetch_year(a.year)
    except (OSError, http.client.HTTPException, ValueError) as e:
        print(f"FETCH FAILED after retries: {e}", file=sys.stderr)
        print(stale_note(a.state, max_days=a.max_age_days) or "Last successful fetch is recent; retry later.",
              file=sys.stderr)
        return 2
    added = update_register(a.register, advisories)
    record_success(a.state)
    if a.severity:
        try:
            n = fill_severity(a.register, _opener_get(), limit=a.severity)
            print(f"severity filled for {n} rows")
        except (OSError, http.client.HTTPException) as e:
            print(f"severity fetch stopped: {e}; rows done so far are saved", file=sys.stderr)
    for i in added:
        print("NEW", i)
    todo = untriaged(a.register)
    print(f"{len(added)} new; {len(todo)} issued since 25 Nov 2026 not yet assessed (para 4(b), para 5); register: {a.register}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
