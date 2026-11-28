"""python3 -m regwatch certin [--year 2026] [--register register.csv]

Pulls CERT-In advisories, appends new ones to the register, prints what still
needs an applicability assessment.
"""
import argparse, datetime, sys
from regwatch.certin import fetch_year, update_register, untriaged


def main(argv=None):
    p = argparse.ArgumentParser(prog="regwatch")
    p.add_argument("source", choices=["certin"])
    p.add_argument("--year", type=int, default=datetime.date.today().year)
    p.add_argument("--register", default="certin_register.csv")
    a = p.parse_args(argv)
    added = update_register(a.register, fetch_year(a.year))
    for i in added:
        print("NEW", i)
    todo = untriaged(a.register)
    print(f"{len(added)} new; {len(todo)} not yet assessed (para 4(b)); register: {a.register}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
