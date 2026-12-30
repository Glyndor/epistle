"""Tests for empty ref directories in rust_audit_combine."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from rust_audit.test_rust_audit_combine import REPO_ROOT, _audit, _write_artifact, COMBINE_PY


class TestEmptyRefDirectory(unittest.TestCase):
	def test_empty_ref_directory_without_run_url_exits_two(self) -> None:
		with tempfile.TemporaryDirectory() as tmp:
			directory = Path(tmp)
			(directory / "audit-json-develop").mkdir()
			_write_artifact(directory, "main", _audit([]))
			proc = subprocess.run(
				[sys.executable, str(COMBINE_PY), str(directory), "--no-lookup"],
				capture_output=True,
				text=True,
				check=False,
				cwd=str(REPO_ROOT),
			)
		self.assertEqual(proc.returncode, 2, msg=proc.stdout + proc.stderr)
		self.assertNotIn('"clean": true', proc.stdout)


if __name__ == "__main__":
	unittest.main()
