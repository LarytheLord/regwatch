import csv, os, tempfile, unittest
from regwatch import certin

FX = os.path.join(os.path.dirname(__file__), "fixtures")
read = lambda n: open(os.path.join(FX, n), encoding="utf-8", errors="replace").read()


class Severity(unittest.TestCase):
    def test_note_detail(self):
        self.assertEqual(certin.parse_severity(read("civn_detail_0580.html")), "CRITICAL")

    def test_advisory_detail(self):
        self.assertEqual(certin.parse_severity(read("ciad_detail_0062.html")), "CRITICAL")

    def test_missing(self):
        self.assertEqual(certin.parse_severity("<html>no rating here</html>"), "")


class NoteUrl(unittest.TestCase):
    def test_notes_link_to_pubvlnotes01(self):
        r = certin.parse_notes(read("civn_2026_p1.html"))[0]
        self.assertIn("pageid=PUBVLNOTES01&VLCODE=CIVN-2026-0580", r["url"])

    def test_old_wrong_url_is_repaired(self):
        p = os.path.join(tempfile.mkdtemp(), "r.csv")
        bad = {"id": "CIVN-2026-0580", "date": "2026-11-27", "title": "t",
               "url": certin.BASE + "/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIVN-2026-0580"}
        certin.update_register(p, [bad], today="2026-11-28")
        good = dict(bad, url=certin.BASE + "/s2cMainServlet?pageid=PUBVLNOTES01&VLCODE=CIVN-2026-0580")
        self.assertEqual(certin.update_register(p, [good], today="2026-11-29"), [])
        self.assertEqual(list(csv.DictReader(open(p)))[0]["url"], good["url"])


class Fill(unittest.TestCase):
    def setUp(self):
        self.p = os.path.join(tempfile.mkdtemp(), "r.csv")
        rows = [{"id": f"CIVN-2026-000{i}", "date": "2026-01-0" + str(i), "title": "t", "url": certin.BASE + f"/x?{i}"} for i in (1, 2, 3)]
        certin.update_register(self.p, rows, today="2026-11-28")
        regs = list(csv.DictReader(open(self.p)))
        regs[0]["severity"] = "LOW (our view)"
        with open(self.p, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=certin.FIELDS); w.writeheader(); w.writerows(regs)

    def test_fills_only_empty_and_respects_limit(self):
        calls = []
        def get(url):
            calls.append(url)
            return "Severity Rating: High Systems"
        n = certin.fill_severity(self.p, get, limit=1, pause=0)
        self.assertEqual(n, 1)
        self.assertEqual(len(calls), 1)
        rows = {r["id"]: r["severity"] for r in csv.DictReader(open(self.p))}
        self.assertEqual(rows["CIVN-2026-0003"], "LOW (our view)")
        self.assertEqual(sorted(rows.values()), ["", "HIGH", "LOW (our view)"])

    def test_page_without_rating_is_marked_so_not_refetched(self):
        certin.fill_severity(self.p, lambda u: "nothing", limit=5, pause=0)
        rows = [r["severity"] for r in csv.DictReader(open(self.p))]
        self.assertEqual(rows.count("NOT STATED"), 2)


if __name__ == "__main__":
    unittest.main()


class Para5(unittest.TestCase):
    def test_only_items_from_25_nov_2026_are_due(self):
        p = os.path.join(tempfile.mkdtemp(), "r.csv")
        rows = [{"id": "CIVN-2026-0570", "date": "2026-11-25", "title": "t", "url": "u"},
                {"id": "CIVN-2026-0568", "date": "2026-11-20", "title": "t", "url": "u"}]
        certin.update_register(p, rows, today="2026-11-28")
        self.assertEqual([r["id"] for r in certin.untriaged(p)], ["CIVN-2026-0570"])
        self.assertEqual(len(certin.untriaged(p, since="")), 2)
