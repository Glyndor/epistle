"""The Rust jobs that restore a cargo cache stay small: no debug information, no incremental state, and a cache
prefix of their own that the large caches of the past never match.

GitHub keeps a fixed quota of caches per repository, so a job whose target directory carries debug information
evicts the caches of the other jobs. These tests read the workflows as they are written.
"""

import unittest
from pathlib import Path

import ci_yaml

ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS = ROOT / ".github/workflows"
CACHE_ACTION = "./.github/actions/rust-cache"
DEBUG_OFF = {"CARGO_PROFILE_DEV_DEBUG", "CARGO_PROFILE_TEST_DEBUG", "CARGO_INCREMENTAL"}
JOBS = (
    ("db.yml", "db-tests", DEBUG_OFF),
    ("e2e.yml", "e2e", DEBUG_OFF | {"CARGO_PROFILE_RELEASE_DEBUG"}),
    ("upgrade.yml", "upgrade", DEBUG_OFF | {"CARGO_PROFILE_RELEASE_DEBUG"}),
)


def job(file_name, job_name):
    return ci_yaml.load(WORKFLOWS / file_name)["jobs"][job_name]


def cache_steps(job_definition):
    return [step for step in job_definition["steps"] if step.get("uses") == CACHE_ACTION]


class DebugAndIncrementalOff(unittest.TestCase):
    def test_each_job_turns_off_debug_information_and_incremental_compilation(self):
        for file_name, job_name, names in JOBS:
            with self.subTest(job=job_name):
                env = job(file_name, job_name)["env"]
                for name in sorted(names):
                    self.assertEqual(env.get(name), "0", f"{name} is not \"0\" in {job_name}")


class CacheSteps(unittest.TestCase):
    def test_each_job_has_exactly_two_cache_steps_with_one_shared_prefix(self):
        for file_name, job_name, _ in JOBS:
            with self.subTest(job=job_name):
                steps = cache_steps(job(file_name, job_name))
                self.assertEqual(len(steps), 2, f"{job_name} has {len(steps)} rust-cache steps")
                prefixes = {step["with"]["prefix"] for step in steps}
                self.assertEqual(len(prefixes), 1, f"{job_name} uses different prefixes: {prefixes}")

    def test_the_prefix_of_each_job_is_a_slim_one(self):
        for file_name, job_name, _ in JOBS:
            with self.subTest(job=job_name):
                prefix = cache_steps(job(file_name, job_name))[0]["with"]["prefix"]
                self.assertIn("-slim", prefix)


if __name__ == "__main__":
    unittest.main()
