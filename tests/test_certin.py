"""CERT-In advisory register for IFSCA circular IFSCA-CSD/MSC/05/2026-DCS (25 Nov 2026).

Offline: parses a saved copy of the CERT-In 2026 advisory list page.
"""
import csv, os, tempfile, unittest

from regwatch.certin import parse_advisories, update_register, untriaged, FIELDS

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "advisories_2026_page1.html")


class ParseTests(unittest.TestCase):
    def setUp(self):
        self.rows = parse_advisories(open(FIX, encoding="utf-8", errors="ignore").read())

    def test_reads_id_date_title(self):
        top = self.rows[0]
        self.assertEqual(top["id"], "CIAD-2026-0062")
        self.assertEqual(top["date"], "2026-11-20")
        self.assertIn("Agentic Offensive Frameworks", top["title"])
        # The link the CERT-In page itself uses.
        self.assertEqual(top["url"], "https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0062")

    def test_all_rows_have_ids_and_no_duplicates(self):
        ids = [r["id"] for r in self.rows]
        self.assertGreaterEqual(len(ids), 10)
        self.assertEqual(len(ids), len(set(ids)))


class PagerTextTests(unittest.TestCase):
    def test_last_title_does_not_swallow_the_pager(self):
        page = ('<td>CERT-In Advisory CIAD-2026-0001</td><td>(January 13, 2026)</td>'
                '<td>Multiple Vulnerabilities in SAP Products</td>'
                'Previous &nbsp; |&nbsp; <span class=subhead><a href=/Advisories.jsp?next=15> Next >></a></span>'
                '<p>" Install genuine and updated software "</p>')
        self.assertEqual(parse_advisories(page)[0]["title"], "Multiple Vulnerabilities in SAP Products")


class RegisterTests(unittest.TestCase):
    def test_new_rows_added_and_filled_rows_kept(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "register.csv")
            update_register(path, [{"id": "CIAD-2026-0001", "date": "2026-01-02", "title": "A"}], today="2026-11-28")
            # A person assesses the advisory.
            rows = list(csv.DictReader(open(path)))
            rows[0]["applicable"] = "N"
            rows[0]["assessed_on"] = "2026-11-28"
            with open(path, "w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=FIELDS); w.writeheader(); w.writerows(rows)
            added = update_register(path, [{"id": "CIAD-2026-0001", "date": "2026-01-02", "title": "A changed"},
                                           {"id": "CIAD-2026-0002", "date": "2026-01-05", "title": "B"}], today="2026-11-29")
            self.assertEqual(added, ["CIAD-2026-0002"])
            rows = {r["id"]: r for r in csv.DictReader(open(path))}
            self.assertEqual(rows["CIAD-2026-0001"]["applicable"], "N")
            self.assertEqual(rows["CIAD-2026-0001"]["title"], "A")
            self.assertEqual(rows["CIAD-2026-0002"]["received_on"], "2026-11-29")

    def test_untriaged_lists_rows_without_assessment(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "register.csv")
            update_register(path, [{"id": "X1", "date": "2026-11-20", "title": "a"},
                                   {"id": "X2", "date": "2026-11-21", "title": "b"}], today="2026-11-28")
            self.assertEqual(sorted(r["id"] for r in untriaged(path, since="")), ["X1", "X2"])


if __name__ == "__main__":
    unittest.main()
