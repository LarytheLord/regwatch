import os, tempfile, unittest
from regwatch.certin import with_retries, record_success, stale_note


class Retry(unittest.TestCase):
    def test_retries_then_succeeds(self):
        calls = []
        def get(u):
            calls.append(u)
            if len(calls) < 3:
                raise OSError("timed out")
            return "ok"
        self.assertEqual(with_retries(get, tries=3, wait=0)("u"), "ok")
        self.assertEqual(len(calls), 3)

    def test_gives_up_and_raises(self):
        def get(u):
            raise OSError("timed out")
        with self.assertRaises(OSError):
            with_retries(get, tries=2, wait=0)("u")


class Stale(unittest.TestCase):
    def setUp(self):
        self.p = os.path.join(tempfile.mkdtemp(), "state.json")

    def test_never_fetched(self):
        self.assertIn("never", stale_note(self.p, today="2026-11-28"))

    def test_fresh_has_no_note(self):
        record_success(self.p, today="2026-11-28")
        self.assertEqual(stale_note(self.p, today="2026-11-29", max_days=2), "")

    def test_old_fetch_warns(self):
        record_success(self.p, today="2026-11-20")
        note = stale_note(self.p, today="2026-11-28", max_days=2)
        self.assertIn("2026-11-20", note)
        self.assertIn("8 days", note)


if __name__ == "__main__":
    unittest.main()
