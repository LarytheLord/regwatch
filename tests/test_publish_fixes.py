import csv, os, tempfile, unittest
from unittest import mock
from regwatch import certin
from regwatch.__main__ import main


def _tmp():
    d = tempfile.mkdtemp()
    return os.path.join(d, "reg.csv"), os.path.join(d, "state.json")


class LayoutChange(unittest.TestCase):
    def test_empty_first_page_is_a_failure_not_zero_new(self):
        with mock.patch.object(certin, "_opener_get", return_value=lambda u: "<html>new layout</html>"):
            with self.assertRaises(OSError):
                certin.fetch_list("PUBADVLIST02", 2026, pause=0)

    def test_main_exits_2_and_keeps_stale_clock(self):
        reg, state = _tmp()
        certin.record_success(state, "2026-01-01")
        with mock.patch.object(certin, "_opener_get", return_value=lambda u: "<html></html>"):
            rc = main(["certin", "--register", reg, "--state", state, "--severity", "0"])
        self.assertEqual(rc, 2)
        self.assertIn("2026-01-01", open(state).read())

    def test_value_error_is_reported_not_traceback(self):
        reg, state = _tmp()
        with mock.patch("regwatch.__main__.fetch_year", side_effect=ValueError("bad date")):
            self.assertEqual(main(["certin", "--register", reg, "--state", state]), 2)


class EmptyYear(unittest.TestCase):
    def test_real_list_page_with_no_items_is_ok(self):
        page = "<html><h1>Vulnerability Notes</h1><p>No records</p></html>"
        with mock.patch.object(certin, "_opener_get", return_value=lambda u: page):
            self.assertEqual(certin.fetch_list("VLNLIST02", 2027, pause=0), [])

    def test_ids_present_but_unparsed_is_failure(self):
        page = "<html><h1>Vulnerability Notes</h1><div>CIVN-2027-0001 new format</div></html>"
        with mock.patch.object(certin, "_opener_get", return_value=lambda u: page):
            with self.assertRaises(OSError):
                certin.fetch_list("VLNLIST02", 2027, pause=0)


    def test_real_site_page_with_nav_but_not_a_list_is_failure(self):
        # Saved CERT-In page (pageid=AUTHORITY, 5 Dec 2026): full site nav, no list heading.
        path = os.path.join(os.path.dirname(__file__), "fixtures", "nonlist_authority.html")
        page = open(path, encoding="utf-8", errors="replace").read()
        for pageid in ("PUBADVLIST02", "VLNLIST02"):
            with mock.patch.object(certin, "_opener_get", return_value=lambda u: page):
                with self.assertRaises(OSError):
                    certin.fetch_list(pageid, 2027, pause=0)


class LaterPage(unittest.TestCase):
    def test_error_page_after_first_page_is_failure(self):
        first = open(os.path.join(os.path.dirname(__file__), "fixtures", "civn_2026_p1.html"), encoding="utf-8", errors="replace").read()
        bad = open(os.path.join(os.path.dirname(__file__), "fixtures", "nonlist_authority.html"), encoding="utf-8", errors="replace").read()
        pages = iter([first, bad])
        with mock.patch.object(certin, "_opener_get", return_value=lambda u: next(pages)):
            with self.assertRaises(OSError):
                certin.fetch_list("VLNLIST02", 2026, pause=0)


class HandEdited(unittest.TestCase):
    def test_extra_and_missing_columns_survive(self):
        reg, _ = _tmp()
        with open(reg, "w", newline="") as f:
            f.write("id,date,title,url,owner\nCIAD-2026-0001,2026-01-01,t,,alice\n")
        certin.update_register(reg, [{"id": "CIAD-2026-0002", "date": "2026-01-02", "title": "u", "url": ""}])
        rows = list(csv.DictReader(open(reg)))
        self.assertEqual({r["id"]: r["owner"] for r in rows}, {"CIAD-2026-0001": "alice", "CIAD-2026-0002": ""})
        self.assertEqual(len(certin.untriaged(reg, since="")), 2)

    def test_person_edited_url_is_kept(self):
        reg, _ = _tmp()
        row = {"id": "CIAD-2026-0001", "date": "2026-01-01", "title": "t", "url": certin.BASE + "/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0001"}
        certin.update_register(reg, [row])
        rows = list(csv.DictReader(open(reg)))
        rows[0]["url"] = "https://intranet.example/ticket/7"
        certin._write(reg, rows)
        certin.update_register(reg, [row])
        self.assertEqual(list(csv.DictReader(open(reg)))[0]["url"], "https://intranet.example/ticket/7")

    def test_formula_title_is_neutralised(self):
        reg, _ = _tmp()
        certin.update_register(reg, [{"id": "CIAD-2026-0003", "date": "2026-01-03", "title": "=HYPERLINK(1)", "url": ""}])
        self.assertTrue(list(csv.DictReader(open(reg)))[0]["title"].startswith("'="))


class Severity(unittest.TestCase):
    def test_blank_rating_does_not_capture_next_label(self):
        self.assertEqual(certin.parse_severity("<p>Severity Rating: </p><p>Software Affected</p>"), "")

    def test_non_certin_url_is_not_fetched(self):
        reg, _ = _tmp()
        certin.update_register(reg, [{"id": "CIAD-2026-0004", "date": "2026-01-04", "title": "t", "url": "file:///etc/passwd"}])
        calls = []
        certin.fill_severity(reg, lambda u: calls.append(u) or "", pause=0)
        self.assertEqual(calls, [])


class HeadingTag(unittest.TestCase):
    def test_breadcrumb_link_alone_is_not_a_list_heading(self):
        # Real CERT-In pages carry "Vulnerability Notes" in a breadcrumb link; only the H2 marks a list page.
        page = ('<html><a href="/s2cMainServlet?pageid=VLNLIST"><SPAN class=subhead>'
                '<font face="Verdana" color=blue>Vulnerability Notes</font></SPAN></a><p>Error</p></html>')
        with mock.patch.object(certin, "_opener_get", return_value=lambda u: page):
            with self.assertRaises(OSError):
                certin.fetch_list("VLNLIST02", 2027, pause=0)

    def test_real_h2_heading_with_no_items_is_ok(self):
        page = ('<html><TD><BR><H2><SPAN class=subhead><font face="Verdana">Vulnerability Notes</font>'
                '</SPAN><BR></H2></TD></html>')
        with mock.patch.object(certin, "_opener_get", return_value=lambda u: page):
            self.assertEqual(certin.fetch_list("VLNLIST02", 2027, pause=0), [])

    def test_real_unclosed_h2_past_end_page_is_ok(self):
        # Saved CERT-In advisories page 6 Dec 2026 (next=63, past the end): H2 is never closed, list is empty.
        d = os.path.join(os.path.dirname(__file__), "fixtures")
        first = open(os.path.join(d, "advisories_2026_page1.html"), encoding="utf-8", errors="replace").read()
        end = open(os.path.join(d, "adv_2026_past_end.html"), encoding="utf-8", errors="replace").read()
        pages = iter([first, end])
        with mock.patch.object(certin, "_opener_get", return_value=lambda u: next(pages)):
            self.assertEqual(len(certin.fetch_list("PUBADVLIST02", 2026, pause=0)), 15)


class Overflow(unittest.TestCase):
    def test_row_longer_than_header_is_refused_not_truncated(self):
        reg, _ = _tmp()
        with open(reg, "w", newline="") as f:
            f.write("id,date,title,url\nCIAD-2026-0001,2026-01-01,t,,stray note\n")
        before = open(reg).read()
        with self.assertRaises(ValueError):
            certin.update_register(reg, [{"id": "CIAD-2026-0002", "date": "2026-01-02", "title": "u", "url": ""}])
        self.assertEqual(open(reg).read(), before)

    def test_blank_trailing_cell_is_tolerated(self):
        reg, _ = _tmp()
        with open(reg, "w", newline="") as f:
            f.write("id,date,title,url\nCIAD-2026-0001,2026-01-01,t,,\n")
        self.assertEqual(certin.update_register(reg, []), [])
        self.assertEqual([r["id"] for r in csv.DictReader(open(reg))], ["CIAD-2026-0001"])

    def test_error_names_the_real_file_line(self):
        reg, _ = _tmp()
        with open(reg, "w", newline="") as f:
            f.write('id,date,title,url\nCIAD-2026-0001,2026-01-01,"two\nlines",\nCIAD-2026-0002,2026-01-02,t,,stray\n')
        with self.assertRaisesRegex(ValueError, "line 4 "):
            certin.update_register(reg, [])


if __name__ == "__main__":
    unittest.main()
