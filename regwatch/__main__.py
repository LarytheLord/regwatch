"""python3 -m regwatch certin [--year 2026] [--register register.csv]

Pulls CERT-In advisories, appends new ones to the register, prints what still
needs an applicability assessment.
"""
import argparse, datetime, sys
from regwatch.certin import fetch_year, update_register, untriaged, record_success, stale_note


def main(argv=None):
    p = argparse.ArgumentParser(prog="regwatch")
    p.add_argument("source", choices=["certin"])
    p.add_argument("--year", type=int, default=datetime.date.today().year)
    p.add_argument("--register", default="certin_register.csv")
    p.add_argument("--state", default="certin_state.json")
    p.add_argument("--max-age-days", type=int, default=2)
    a = p.parse_args(argv)
    try:
        advisories = fetch_year(a.year)
    except OSError as e:
        print(f"FETCH FAILED after retries: {e}", file=sys.stderr)
        print(stale_note(a.state, max_days=a.max_age_days) or "Last successful fetch is recent; retry later.",
              file=sys.stderr)
        return 2
    added = update_register(a.register, advisories)
    record_success(a.state)
    for i in added:
        print("NEW", i)
    todo = untriaged(a.register)
    print(f"{len(added)} new; {len(todo)} not yet assessed (para 4(b)); register: {a.register}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
