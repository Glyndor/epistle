"""The release index: what it holds, what it refuses, and that the workflow signs and publishes it."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "update_index.py"
ROOT = HERE.parents[2]


def run(releases, tag="v1.2.3"):
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / "releases.json"
        source.write_text(json.dumps({"releases": releases}))
        out = Path(tmp) / "out.json"
        done = subprocess.run(["python3", "-I", str(SCRIPT), str(source), tag, str(out)],
                              capture_output=True, text=True, check=False)
        return done.returncode, done.stdout, json.loads(out.read_text()) if out.exists() else None


def release(version, **more):
    return {"version": version, "date": "2026-01-02", "security": False, "note": "n", **more}


class Index(unittest.TestCase):
    def test_an_unpadded_release_date_is_refused(self):
        code, out, index = run([release("1.2.3", date="2026-1-5")])
        self.assertEqual(code, 1)
        self.assertIn("does not match format '%Y-%m-%d'", out)
        self.assertIsNone(index)

    def test_a_padded_release_date_is_accepted(self):
        code, out, index = run([release("1.2.3", date="2026-01-05")])
        self.assertEqual(code, 0, out)
        self.assertEqual(index["releases"][0]["date"], "2026-01-05")

    def test_the_index_names_the_latest_release_and_each_one_since(self):
        tagged = release("1.2.3", security=True)
        del tagged["date"]
        code, out, index = run([tagged, release("1.2.2")])
        self.assertEqual(code, 0, out)
        self.assertEqual(index["latest"], "1.2.3")
        self.assertEqual([r["version"] for r in index["releases"]], ["1.2.2", "1.2.3"])
        self.assertEqual(index["releases"][0]["released"], 1767312000)
        self.assertTrue(index["releases"][1]["security"])
        self.assertEqual(index["releases"][1]["date"], index["date"])

    def test_the_release_being_made_needs_its_entry(self):
        code, out, index = run([release("1.2.2")])
        self.assertEqual(code, 1)
        self.assertIn("1.2.3 has no entry", out)
        self.assertIsNone(index)

    def test_an_entry_that_does_not_say_about_security_or_is_not_a_version_is_refused(self):
        silent = release("1.2.3")
        del silent["security"]
        for releases in ([silent], [release("1.2.3"), release("1.3.0-rc.1")], [release("1.2.3"), release("1.2.3")],
                         [release("1.2.3", note="x" * 301)]):
            self.assertEqual(run(releases)[0], 1, releases)

    def test_a_note_with_a_newline_is_refused(self):
        code, out, index = run([release("1.2.3", note="one\ntwo")])
        self.assertEqual(code, 1)
        self.assertIn("is not one line", out)
        self.assertIsNone(index)

    def test_a_note_of_exactly_300_characters_is_accepted(self):
        code, out, index = run([release("1.2.3", note="x" * 300)])
        self.assertEqual(code, 0, out)
        self.assertEqual(index["releases"][0]["note"], "x" * 300)

    def test_the_repository_list_is_read_and_the_workflow_publishes_the_index(self):
        source = json.loads((ROOT / ".github/release/releases.json").read_text())
        self.assertIsInstance(source["releases"], list)
        workflow = (ROOT / ".github/workflows/release.yml").read_text()
        self.assertIn("update_index.py .github/release/releases.json", workflow)
        self.assertIn('cp releases.json "$dist/releases.json"', workflow)


if __name__ == "__main__":
    unittest.main()
