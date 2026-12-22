"""The seed workflow saves the Rust caches that the Rust CI restores, and nothing else.

Each seeding job must restore the same cache key as the job it seeds, run the same toolchain and the same
commands for the cache to be useful, and skip everything once the exact key exists. The compiler is part of
the key, so the toolchain is installed before the lookup and never skipped. The expected values are
read from the workflows that run the jobs, so a change there is checked here without a second edit.
"""

import re
import tomllib
import unittest
from pathlib import Path

import ci_yaml

ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS = ROOT / ".github/workflows"
CACHE_ACTION = "./.github/actions/rust-cache"
SEED = WORKFLOWS / "seed-cache.yml"
REAL = WORKFLOWS / "reusable-rust-ci.yml"
CI = WORKFLOWS / "ci.yml"
ACTION = ROOT / ".github/actions/rust-cache/action.yml"
PAIRS = (("lint", "lint"), ("coverage", "coverage"))
CLIPPY_STEP = "cargo clippy"
COVERAGE_COMMAND = "cargo llvm-cov --locked --workspace --all-features"
COMPONENT = re.compile(r"--component\s+(\S+)")

# The defaults of the reusable workflow's inputs, which the job definitions refer to as ${{ inputs.NAME }}.
REUSABLE_INPUTS = ci_yaml.load(REAL)[True]["workflow_call"]["inputs"]
# The values the CI passes to the reusable workflow. A value that is an expression is not known here, so the default is used.
CI_WITH = ci_yaml.load(CI)["jobs"]["rust"]["with"]
# The defaults of the cache action, for the inputs a job leaves out.
ACTION_DEFAULTS = {name: spec.get("default", "") for name, spec in ci_yaml.load(ACTION)["inputs"].items()}


def effective_input(name):
    value = CI_WITH.get(name)
    if value is None or "${{" in str(value):
        return str(REUSABLE_INPUTS[name].get("default", ""))
    return str(value)


def resolved(text):
    for name in REUSABLE_INPUTS:
        text = text.replace("${{ inputs.%s }}" % name, effective_input(name))
    return text


def cache_steps(job):
    return [step for step in job["steps"] if step.get("uses") == CACHE_ACTION]


def with_value(step, key):
    return step.get("with", {}).get(key, ACTION_DEFAULTS.get(key, ""))


def step_named(job, name):
    for step in job["steps"]:
        if step.get("name") == name:
            return step
    raise AssertionError(f"no step named {name!r}")


def step_running(job, text):
    for step in job["steps"]:
        if text in str(step.get("run", "")):
            return step
    raise AssertionError(f"no step runs {text!r}")


class SeedJobs(unittest.TestCase):
    def setUp(self):
        self.seed = ci_yaml.load(SEED)["jobs"]
        self.real = ci_yaml.load(REAL)["jobs"]
        self.ci_toolchain = CI_WITH["toolchain"]

    def test_each_seeding_job_has_exactly_two_cache_steps(self):
        for seed_name, real_name in PAIRS:
            with self.subTest(job=seed_name):
                self.assertEqual(len(cache_steps(self.seed[seed_name])), 2)

    def test_prefix_is_the_prefix_of_the_job_it_seeds(self):
        for seed_name, real_name in PAIRS:
            with self.subTest(job=seed_name):
                expected = resolved(cache_steps(self.real[real_name])[0]["with"]["prefix"])
                for step in cache_steps(self.seed[seed_name]):
                    self.assertEqual(step["with"]["prefix"], expected)

    def test_extra_path_and_working_directory_are_those_of_the_seeded_job(self):
        for seed_name, real_name in PAIRS:
            for key in ("extra-path", "working-directory"):
                with self.subTest(job=seed_name, input=key):
                    expected = resolved(with_value(cache_steps(self.real[real_name])[0], key))
                    for step in cache_steps(self.seed[seed_name]):
                        self.assertEqual(resolved(with_value(step, key)), expected)

    def test_first_cache_step_only_looks_up_and_the_second_saves(self):
        for seed_name, _ in PAIRS:
            with self.subTest(job=seed_name):
                lookup, save = cache_steps(self.seed[seed_name])
                self.assertEqual(lookup["with"].get("lookup-only"), "true")
                self.assertEqual(save["with"].get("mode"), "save")

    def test_every_step_after_the_lookup_skips_on_an_exact_hit(self):
        for seed_name, _ in PAIRS:
            with self.subTest(job=seed_name):
                steps = self.seed[seed_name]["steps"]
                lookup = cache_steps(self.seed[seed_name])[0]
                toolchain = step_named(self.seed[seed_name], "Install toolchain")
                self.assertIsNone(toolchain.get("if"), "the toolchain is installed before the lookup, so it cannot skip")
                self.assertLess(steps.index(toolchain), steps.index(lookup), "the toolchain is installed after the lookup")
                self.assertEqual(steps.index(lookup), steps.index(toolchain) + 1, "the lookup is not the step after the toolchain")
                expected = f"steps.{lookup['id']}.outputs.cache-hit != 'true'"
                after = steps[steps.index(lookup) + 1 :]
                self.assertTrue(after)
                for step in after:
                    self.assertEqual(step.get("if"), expected, step.get("name", step.get("uses")))

    def test_env_is_that_of_the_seeded_job(self):
        for seed_name, real_name in PAIRS:
            with self.subTest(job=seed_name):
                self.assertEqual(self.seed[seed_name].get("env"), self.real[real_name].get("env"))
        self.assertTrue(self.real["coverage"].get("env"))

    def test_runs_on_is_that_of_the_seeded_job(self):
        for seed_name, real_name in PAIRS:
            with self.subTest(job=seed_name):
                self.assertEqual(self.seed[seed_name]["runs-on"], self.real[real_name]["runs-on"])

    def test_toolchain_of_the_ci_is_installed_by_each_seeding_job(self):
        for seed_name, _ in PAIRS:
            with self.subTest(job=seed_name):
                run = step_named(self.seed[seed_name], "Install toolchain")["run"]
                self.assertIn(self.ci_toolchain, run)

    def test_components_are_those_of_the_seeded_job(self):
        for seed_name, real_name in PAIRS:
            with self.subTest(job=seed_name):
                expected = COMPONENT.search(step_named(self.real[real_name], "Install toolchain")["run"])
                actual = COMPONENT.search(step_named(self.seed[seed_name], "Install toolchain")["run"])
                self.assertIsNotNone(expected)
                self.assertIsNotNone(actual)
                self.assertEqual(actual.group(1), expected.group(1))

    def test_llvm_cov_version_of_the_ci_is_installed_by_the_coverage_seed(self):
        version = effective_input("llvm-cov-version")
        run = step_named(self.seed["coverage"], "Install cargo-llvm-cov")["run"]
        self.assertIn(version, run)

    def test_clippy_command_is_that_of_the_lint_job(self):
        expected = step_running(self.real["lint"], CLIPPY_STEP)["run"]
        actual = step_running(self.seed["lint"], CLIPPY_STEP)["run"]
        self.assertEqual(actual, expected)

    def test_coverage_command_is_the_one_the_coverage_gate_runs(self):
        gate = step_named(self.real["coverage"], "Coverage gate")["run"]
        self.assertIn(COVERAGE_COMMAND, gate)
        self.assertIn(COVERAGE_COMMAND, step_running(self.seed["coverage"], COVERAGE_COMMAND)["run"])

    def test_the_coverage_seed_drops_the_package_artifacts_before_saving(self):
        with (ROOT / "Cargo.toml").open("rb") as handle:
            package = tomllib.load(handle)["package"]["name"]
        job = self.seed["coverage"]
        steps = job["steps"]
        build = step_named(job, "Build the instrumented tests")
        drop = step_named(job, "Drop the artifacts of this package")
        save = next(step for step in cache_steps(job) if step["with"].get("mode") == "save")
        self.assertLess(steps.index(build), steps.index(drop))
        self.assertLess(steps.index(drop), steps.index(save))
        self.assertIn(f"cargo clean --package {package} ", drop["run"])
        self.assertIn("--target-dir target/llvm-cov-target", drop["run"])

    def test_checkout_is_the_one_of_the_seeded_job(self):
        def checkout(job):
            return next(step["uses"] for step in job["steps"] if str(step.get("uses", "")).startswith("actions/checkout"))

        for seed_name, real_name in PAIRS:
            with self.subTest(job=seed_name):
                self.assertEqual(checkout(self.seed[seed_name]), checkout(self.real[real_name]))

    def test_the_only_event_is_a_push_to_develop(self):
        on = ci_yaml.load(SEED)[True]
        self.assertIsInstance(on, dict)
        self.assertEqual(set(on), {"push"})
        self.assertEqual(on["push"], {"branches": ["develop"]})


class ToolchainInTheKey(unittest.TestCase):
    """The compiler is part of the cache key, so a job installs it before it looks the key up."""

    def action_steps(self):
        return ci_yaml.load(ACTION)["runs"]["steps"]

    def action_step(self, prefix):
        for step in self.action_steps():
            if str(step.get("uses", "")).startswith(prefix):
                return step
        raise AssertionError(f"the action has no step using {prefix}")

    def test_the_toolchain_is_part_of_every_key(self):
        marker = "steps.toolchain.outputs.id"
        restore = self.action_step("actions/cache/restore")
        save = self.action_step("actions/cache/save")
        self.assertIn(marker, restore["with"]["key"])
        self.assertIn(marker, save["with"]["key"])
        self.assertIn(marker, restore["with"]["restore-keys"])
        self.assertEqual(restore["with"]["key"], save["with"]["key"])

    def test_the_first_step_of_the_action_reads_the_compiler(self):
        first = self.action_steps()[0]
        self.assertEqual(first.get("id"), "toolchain")
        self.assertIn("rustc -vV", first.get("run", ""))

    def test_every_job_installs_the_toolchain_before_it_uses_the_cache(self):
        for path in ci_yaml.workflow_files(ROOT):
            for name, job in ci_yaml.load(path).get("jobs", {}).items():
                steps = job.get("steps", [])
                cached = [i for i, step in enumerate(steps) if step.get("uses") == CACHE_ACTION]
                if not cached:
                    continue
                installed = [
                    i
                    for i, step in enumerate(steps)
                    if "rustup default" in str(step.get("run", "")) or "rustup toolchain install" in str(step.get("run", ""))
                ]
                with self.subTest(workflow=path.name, job=name):
                    self.assertTrue(installed, f"{path.name}: {name} caches without installing a toolchain")
                    self.assertLess(min(installed), cached[0], f"{path.name}: {name} caches before it installs the toolchain")


if __name__ == "__main__":
    unittest.main()
