import os, unittest
from unittest import mock
from regwatch import certin

HERE = os.path.dirname(__file__)
PAGE = open(os.path.join(HERE, "fixtures", "civn_2026_p1.html"), encoding="utf-8", errors="replace").read()


class ParseNotes(unittest.TestCase):
    def setUp(self):
        self.rows = certin.parse_notes(PAGE)

    def test_all_twenty_notes(self):
        self.assertEqual(len(self.rows), 20)
        self.assertEqual(self.rows[0]["id"], "CIVN-2026-0580")
        self.assertEqual(self.rows[-1]["id"], "CIVN-2026-0561")

    def test_fields(self):
        r = self.rows[0]
        self.assertEqual(r["date"], "2026-11-27")
        self.assertEqual(r["title"], "Multiple Vulnerabilities in Mitel MiCollab")
        self.assertTrue(r["url"].endswith("pageid=PUBVLNOTES01&VLCODE=CIVN-2026-0580"))

    def test_last_title_has_no_footer(self):
        self.assertEqual(self.rows[-1]["title"], "Local Privilege Escalation Vulnerability in Check Point")


class Paging(unittest.TestCase):
    def test_pages_of_twenty_are_followed_until_no_new_rows(self):
        pages = {0: PAGE, 20: PAGE.replace("CIVN-2026-05", "CIVN-2026-04"), 40: PAGE.replace("CIVN-2026-05", "CIVN-2026-04")}
        seen = []
        def fake_get(url):
            off = int(url.split("next=")[1]) if "next=" in url else 0
            seen.append(off)
            return pages[off]
        with mock.patch.object(certin, "_opener_get", return_value=fake_get), mock.patch.object(certin.time, "sleep"):
            rows = certin.fetch_list("VLNLIST02", 2026)
        self.assertEqual(len(rows), 40)
        self.assertEqual(seen, [0, 20, 40])


if __name__ == "__main__":
    unittest.main()
