"""A matrix stops at its first failing leg, except the four that are listed here with the reason they must not."""

import unittest
from pathlib import Path

import ci_yaml

ROOT = Path(__file__).resolve().parents[3]
CUTS = ("${{ github.event_name == 'pull_request' }}", True)
# (workflow, job) -> why its legs are not cut. A matrix that is not here cuts at the first failure, on a
# pull request at least, and has to say so in the file: the default would do it but nobody would read it.
KEPT_WHOLE = {
    ("codeql.yml", "analyze"): "an analysis of security is never cancelled: a failing `actions` analysis must not leave the commit without its Rust one",
    ("release.yml", "build-deb"): "re-running only the failed job keeps the package the other architecture built; the rehearsal of 2026-11-24 took 57 and 40 minutes per leg",
    ("release.yml", "image-build"): "the same: the digest of the architecture that built is kept when only the other is re-run",
    ("rust-audit.yml", "audit"): "scheduled, and both branches (develop and main) have to report whatever the other finds",
}


def matrices():
    for path in ci_yaml.workflow_files(ROOT):
        for job_id, job in ci_yaml.load(path)["jobs"].items():
            strategy = job.get("strategy")
            if isinstance(strategy, dict) and "matrix" in strategy:
                yield path.name, job_id, strategy


class FailFast(unittest.TestCase):
    def test_every_matrix_says_what_it_does_and_cuts_unless_it_is_on_the_list(self):
        seen = set()
        for workflow, job, strategy in matrices():
            self.assertIn("fail-fast", strategy, f"{workflow}: {job} leaves it to the default")
            seen.add((workflow, job))
            if (workflow, job) in KEPT_WHOLE:
                self.assertIs(strategy["fail-fast"], False, f"{workflow}: {job} is listed as kept whole")
            else:
                self.assertIn(strategy["fail-fast"], CUTS, f"{workflow}: {job} does not cut at the first failure and is not on the list")
        self.assertEqual(set(KEPT_WHOLE) - seen, set(), "a listed matrix no longer exists")

    def test_the_reasons_are_written_and_a_reusable_matrix_cuts_in_every_event(self):
        for key, reason in KEPT_WHOLE.items():
            self.assertGreater(len(reason), 40, key)
        extra = ci_yaml.load(ROOT / ".github/workflows/reusable-rust-ci.yml")["jobs"]["test-extra"]["strategy"]
        self.assertIs(extra["fail-fast"], True)


if __name__ == "__main__":
    unittest.main()
