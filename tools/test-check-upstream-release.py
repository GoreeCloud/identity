#!/usr/bin/env python3
"""Offline tests for the upstream release check."""
import contextlib
import importlib.util
import io
import pathlib
import unittest

spec = importlib.util.spec_from_file_location("release_check", pathlib.Path(__file__).with_name("check-upstream-release.py"))
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


def releases(*tags, **flags):
    return [{"tag_name": t, "draft": False, "prerelease": False, **flags} for t in tags]


class ReleaseTests(unittest.TestCase):
    def test_orders_versions_as_numbers(self):
        self.assertEqual(check.newer((26, 8, 4), releases("26.8.10", "26.8.4", "26.8.3", "27.0.0", "nightly")),
                         [(26, 8, 10), (27, 0, 0)])
        self.assertEqual(check.newer((26, 8, 4), releases("26.8.4", "26.7.9")), [])

    def test_ignores_drafts_and_previews(self):
        listed = releases("26.8.4") + releases("26.8.5", draft=True) + releases("26.8.6", prerelease=True)
        self.assertEqual(check.newer((26, 8, 4), listed), [])

    def test_a_useless_answer_is_a_failure(self):
        for answer in ([], releases("nightly"), releases("26.8.3"), {"message": "rate limited"}):
            with self.assertRaises(ValueError):
                check.newer((26, 8, 4), answer)

    def test_reads_one_pinned_tag(self):
        self.assertEqual(check.pinned("- Tag: 26.8.4\n- First import: 26.8.2, commit x\n"), (26, 8, 4))
        for text in ("", "- Tag: main\n", "- Tag: 26.8.4\n- Tag: 26.8.2\n"):
            with self.assertRaises(ValueError):
                check.pinned(text)

    def test_exit_codes(self):
        def run(answer):
            def fetch():
                if isinstance(answer, Exception):
                    raise answer
                return answer
            original, check.fetch = check.fetch, fetch
            try:
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    return check.main(), out.getvalue()
            finally:
                check.fetch = original
        text = (pathlib.Path(__file__).resolve().parents[1] / "UPSTREAM.md").read_text()
        current = ".".join(map(str, check.pinned(text)))
        self.assertEqual(run(releases(current))[0], 0)
        status, output = run(releases(current, "999.0.0"))
        self.assertEqual(status, 1)
        self.assertIn("releases/tag/999.0.0", output)
        for failure in (OSError("private detail"), [], [None]):
            status, output = run(failure)
            self.assertEqual(status, 2)
            self.assertNotIn("private detail", output)


if __name__ == "__main__":
    unittest.main()
