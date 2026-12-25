"""The Rust tests that read the workflows and the docs, and the library modules that do: what the lists name and what they refuse."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ci_wiring import discover

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / ".github/scripts/ci_wiring/discover.py"


def tree(files):
    """A temporary repository holding the given files; the caller adds a manifest when it needs one."""
    directory = tempfile.TemporaryDirectory()
    root = Path(directory.name)
    for path, text in files.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    return directory, root


def manifest(*names):
    return '[package]\nautotests = false\n\n' + "".join(
        f'[[test]]\nname = "{name}"\npath = "tests/{name}.rs"\n\n' for name in names)


class TheIntegrationSetOfThisRepository(unittest.TestCase):
    def test_it_names_the_tests_that_read_the_workflows_and_the_docs(self):
        names = discover.wiring_tests(ROOT)
        self.assertIn("dependabot_config", names)
        self.assertIn("repository_paths_exist", names)
        self.assertIn("workflow_hash_files_no_glob", names)
        self.assertEqual(names, sorted(names))
        self.assertEqual(len(set(names)), len(names))

    def test_the_script_prints_the_same_names_one_per_line(self):
        done = subprocess.run([sys.executable, "-I", str(SCRIPT)], cwd=ROOT, capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.split("\n")[:-1], discover.wiring_tests(ROOT))


class TheIntegrationRules(unittest.TestCase):
    def test_a_test_that_names_no_marker_is_left_out(self):
        directory, root = tree({
            "Cargo.toml": manifest("plain", "marked"),
            "tests/plain.rs": "#[test] fn plain() {}\n",
            "tests/marked.rs": 'const WORKFLOW: &str = include_str!("../.github/workflows/ci.yml");\n',
        })
        self.addCleanup(directory.cleanup)
        self.assertEqual(discover.wiring_tests(root), ["marked"])

    def test_every_marker_counts(self):
        for marker in (".github/", ".github", "README.md", "CONTRIBUTING.md", "docs/", '"docs"', '".github"'):
            with self.subTest(marker=marker):
                directory, root = tree({
                    "Cargo.toml": manifest("one", "plain"),
                    "tests/one.rs": f'const TEXT: &str = "{marker}";\n',
                    "tests/plain.rs": "#[test] fn plain() {}\n",
                })
                self.addCleanup(directory.cleanup)
                self.assertEqual(discover.wiring_tests(root), ["one"])

    def test_a_join_of_dot_github_without_a_slash_is_in(self):
        directory, root = tree({
            "Cargo.toml": manifest("joined"),
            "tests/joined.rs": 'let dir = root().join(".github").join("workflows");\n',
        })
        self.addCleanup(directory.cleanup)
        self.assertEqual(discover.wiring_tests(root), ["joined"])

    def test_a_marker_in_a_comment_of_an_integration_test_includes_it(self):
        directory, root = tree({
            "Cargo.toml": manifest("commented"),
            "tests/commented.rs": "// the rules live in docs/cli.md\n#[test] fn none() {}\n",
        })
        self.addCleanup(directory.cleanup)
        self.assertEqual(discover.wiring_tests(root), ["commented"])

    def test_a_marker_reached_through_mod_is_in(self):
        directory, root = tree({
            "Cargo.toml": manifest("deep"),
            "tests/deep.rs": "mod inner;\n",
            "tests/inner.rs": 'const DOC: &str = "docs/";\n',
        })
        self.addCleanup(directory.cleanup)
        self.assertEqual(discover.wiring_tests(root), ["deep"])

    def test_a_marker_reached_through_a_path_attribute_is_in(self):
        directory, root = tree({
            "Cargo.toml": manifest("pathed"),
            "tests/pathed.rs": '#[path = "shared/data.rs"]\n#[allow(dead_code)]\nmod data;\n',
            "tests/shared/data.rs": 'const README: &str = "README.md";\n',
        })
        self.addCleanup(directory.cleanup)
        self.assertEqual(discover.wiring_tests(root), ["pathed"])

    def test_a_mod_inside_an_inline_module_resolves_to_its_nested_file(self):
        directory, root = tree({
            "Cargo.toml": manifest("nested"),
            "tests/nested.rs": "mod outer { mod inner; }\n",
            "tests/outer/inner.rs": 'const DOC: &str = "docs/";\n',
        })
        self.addCleanup(directory.cleanup)
        self.assertEqual(discover.wiring_tests(root), ["nested"])

    def test_a_mod_in_a_comment_or_a_literal_declares_nothing(self):
        directory, root = tree({
            "Cargo.toml": manifest("commented", "quoted"),
            "tests/commented.rs": "// mod ghost;\n",
            "tests/quoted.rs": 'const TEXT: &str = "mod ghost;";\n',
        })
        self.addCleanup(directory.cleanup)
        with self.assertRaisesRegex(discover.WiringError, "no test target reads"):
            discover.wiring_tests(root)

    def test_a_nested_block_comment_is_one_comment(self):
        text = "/* a /* b */ mod ghost; */\n"
        spans = discover.tokens(text)
        self.assertEqual(len(spans), 1)
        self.assertTrue(spans[0][1])
        self.assertEqual(spans[0][0], (0, text.index("\n")))
        directory, root = tree({
            "Cargo.toml": manifest("nested_comment"),
            "tests/nested_comment.rs": text,
        })
        self.addCleanup(directory.cleanup)
        with self.assertRaisesRegex(discover.WiringError, "no test target reads"):
            discover.wiring_tests(root)

    def test_a_test_target_without_a_path_uses_the_default_location(self):
        directory, root = tree({
            "Cargo.toml": '[[test]]\nname = "defaulted"\n\n',
            "tests/defaulted.rs": 'const DOC: &str = "docs/";\n',
        })
        self.addCleanup(directory.cleanup)
        self.assertEqual(discover.targets(root), [("defaulted", "tests/defaulted.rs")])
        self.assertEqual(discover.wiring_tests(root), ["defaulted"])

    def test_a_manifest_without_a_test_target_fails(self):
        directory, root = tree({
            "Cargo.toml": '[package]\nname = "empty"\nversion = "0.0.0"\n',
        })
        self.addCleanup(directory.cleanup)
        with self.assertRaisesRegex(discover.WiringError, "no test target reads"):
            discover.wiring_tests(root)

    def test_a_comment_before_a_module_declaration_does_not_hide_it(self):
        directory, root = tree({
            "Cargo.toml": manifest("commented_path"),
            "tests/commented_path.rs": '// #[allow(dead_code)]\nmod data;\n',
            "tests/data.rs": 'const DOC: &str = "docs/";\n',
        })
        self.addCleanup(directory.cleanup)
        self.assertEqual(discover.wiring_tests(root), ["commented_path"])

    def test_string_comment_markers_before_a_module_do_not_hide_the_declaration(self):
        directory, root = tree({
            "Cargo.toml": manifest("string_comments"),
            "tests/string_comments.rs": 'let slash = "//"; let block = "/*"; mod child;\n',
            "tests/child.rs": 'const DOC: &str = "docs/";\n',
        })
        self.addCleanup(directory.cleanup)
        self.assertEqual(discover.wiring_tests(root), ["string_comments"])

    def test_concat_arguments_join_contents_and_keep_raw_string_contents(self):
        code = 'concat!("../", r#"CONTRIBUTING"#, ".md")'
        literals = [(match.start(), match.end(), match.group()) for match in discover.TOKENS.finditer(code)]
        self.assertEqual(discover.literal_arguments(code, literals),
                         [(0, '"../CONTRIBUTING.md"')])

    def test_nested_concat_arguments_are_joined(self):
        directory, root = tree({
            "Cargo.toml": manifest("nested_concat"),
            "tests/nested_concat.rs": 'const D: &str = include_str!(concat!("../", concat!("docs/", "cli.md")));\n',
        })
        self.addCleanup(directory.cleanup)
        self.assertEqual(discover.wiring_tests(root), ["nested_concat"])

    def test_default_cargo_test_targets_are_discovered(self):
        directory, root = tree({
            "Cargo.toml": '[package]\nname = "defaults"\nversion = "0.0.0"\n',
            "tests/flat.rs": 'const DOC: &str = "docs/";\n',
            "tests/grouped/main.rs": 'const DOC: &str = "docs/";\n',
        })
        self.addCleanup(directory.cleanup)
        self.assertEqual(discover.targets(root), [("flat", "tests/flat.rs"), ("grouped", "tests/grouped/main.rs")])
        self.assertEqual(discover.wiring_tests(root), ["flat", "grouped"])

    def test_a_test_target_without_a_name_is_a_wiring_error(self):
        directory, root = tree({"Cargo.toml": '[[test]]\npath = "tests/x.rs"\n'})
        self.addCleanup(directory.cleanup)
        with self.assertRaisesRegex(discover.WiringError, r"\[\[test\]\] entry has no name"):
            discover.targets(root)

    def test_two_path_modules_reaching_the_same_file_keep_both_module_paths(self):
        directory, root = tree({
            "Cargo.toml": manifest("shared"),
            "tests/shared.rs": '#[path = "data.rs"]\nmod first;\n#[path = "data.rs"]\nmod second;\n',
            "tests/data.rs": 'const DOC: &str = "docs/";\n',
        })
        self.addCleanup(directory.cleanup)
        self.assertEqual([path for _, path, _ in discover.walk(root, "tests/shared.rs")],
                         [(), ("second",), ("first",)])

    def test_autotests_false_does_not_add_default_test_targets(self):
        directory, root = tree({
            "Cargo.toml": '[package]\nname = "disabled"\nversion = "0.0.0"\nautotests = false\n',
            "tests/ignored.rs": 'const DOC: &str = "docs/";\n',
        })
        self.addCleanup(directory.cleanup)
        self.assertEqual(discover.targets(root), [])

    def test_autotests_false_keeps_named_targets(self):
        directory, root = tree({
            "Cargo.toml": '[package]\nautotests = false\n\n[[test]]\nname = "named"\n',
            "tests/named.rs": 'const DOC: &str = "docs/";\n',
        })
        self.addCleanup(directory.cleanup)
        self.assertEqual(discover.targets(root), [("named", "tests/named.rs")])
        self.assertEqual(discover.wiring_tests(root), ["named"])

    def test_explicit_test_path_replaces_default_source_for_its_name(self):
        directory, root = tree({
            "Cargo.toml": '[package]\n\n[[test]]\nname = "chosen"\npath = "tests/paths/chosen.rs"\n',
            "tests/chosen.rs": 'const DOC: &str = "docs/";\n',
            "tests/paths/chosen.rs": "#[test] fn plain() {}\n",
        })
        self.addCleanup(directory.cleanup)
        self.assertEqual(discover.targets(root), [("chosen", "tests/paths/chosen.rs")])
        with self.assertRaisesRegex(discover.WiringError, "no test target reads"):
            discover.wiring_tests(root)

    def test_inline_module_with_struct_resolves_its_nested_module(self):
        directory, root = tree({
            "Cargo.toml": manifest("struct_nested"),
            "tests/struct_nested.rs": "mod outer { struct S { a: u8 } mod inner; }\n",
            "tests/outer/inner.rs": 'const DOC: &str = "docs/";\n',
        })
        self.addCleanup(directory.cleanup)
        self.assertEqual(discover.wiring_tests(root), ["struct_nested"])

    def test_malformed_manifest_exits_one_without_stdout_and_reports_stderr(self):
        directory, root = tree({
            "Cargo.toml": "[package\n",
            ".github/scripts/ci_wiring/discover.py": SCRIPT.read_text(),
        })
        self.addCleanup(directory.cleanup)
        done = subprocess.run([sys.executable, "-I", str(root / ".github/scripts/ci_wiring/discover.py")],
                              cwd=root, capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 1)
        self.assertEqual(done.stdout, "")
        self.assertIn("discover.py:", done.stderr)

    def test_a_module_declared_pub_crate_is_followed(self):
        directory, root = tree({
            "Cargo.toml": manifest("crate_visible"),
            "tests/crate_visible.rs": "pub(crate) mod inner;\n",
            "tests/inner.rs": 'const DOC: &str = "docs/";\n',
        })
        self.addCleanup(directory.cleanup)
        self.assertEqual(discover.wiring_tests(root), ["crate_visible"])

    def test_a_module_that_names_itself_by_a_path_attribute_ends_and_is_found_once(self):
        directory, root = tree({
            "Cargo.toml": manifest("selfish"),
            "tests/selfish.rs": '#[path = "selfish.rs"]\nmod selfish;\nconst DOC: &str = "docs/";\n',
        })
        self.addCleanup(directory.cleanup)
        found = discover.walk(root, "tests/selfish.rs")
        self.assertEqual([file.name for file, _, _ in found], ["selfish.rs"])
        self.assertEqual(discover.wiring_tests(root), ["selfish"])

    def test_a_file_with_an_invalid_byte_in_a_comment_is_read(self):
        directory, root = tree({
            "Cargo.toml": manifest("broken_bytes"),
            "tests/broken_bytes.rs": "",
        })
        self.addCleanup(directory.cleanup)
        (root / "tests/broken_bytes.rs").write_bytes(b"// \xff\nconst DOC: &str = \"docs/\";\n")
        self.assertEqual(discover.wiring_tests(root), ["broken_bytes"])

    def test_a_char_literal_quote_does_not_open_a_string_and_a_lifetime_does_not_either(self):
        directory, root = tree({
            "Cargo.toml": manifest("chars"),
            "tests/chars.rs": "const Q: char = '\"'; mod after; let s = \"a\";\nfn lifetime<'a>(x: &'a str) -> &'a str { x }\n",
            "tests/after.rs": 'const DOC: &str = "docs/";\n',
        })
        self.addCleanup(directory.cleanup)
        self.assertEqual(discover.wiring_tests(root), ["chars"])

    def test_a_marker_in_a_file_the_target_does_not_reach_is_not_enough(self):
        directory, root = tree({
            "Cargo.toml": manifest("unreached"),
            "tests/unreached.rs": "#[test] fn only() {}\n",
            "tests/stray.rs": 'const DOC: &str = "docs/";\n',
        })
        self.addCleanup(directory.cleanup)
        with self.assertRaisesRegex(discover.WiringError, "no test target reads"):
            discover.wiring_tests(root)

    def test_a_missing_source_path_fails(self):
        directory, root = tree({
            "Cargo.toml": manifest("present") + '[[test]]\nname = "gone"\npath = "tests/gone.rs"\n',
            "tests/present.rs": 'const R: &str = "README.md";\n',
        })
        self.addCleanup(directory.cleanup)
        with self.assertRaisesRegex(discover.WiringError, "test source does not exist: tests/gone.rs"):
            discover.wiring_tests(root)

    def test_a_declared_module_that_is_missing_fails(self):
        directory, root = tree({
            "Cargo.toml": manifest("broken"),
            "tests/broken.rs": "mod absent;\n",
        })
        self.addCleanup(directory.cleanup)
        with self.assertRaisesRegex(discover.WiringError, "declares a module that does not exist: absent"):
            discover.wiring_tests(root)

    def test_an_empty_set_fails_and_the_script_exits_one_with_nothing_on_stdout(self):
        directory, root = tree({
            "Cargo.toml": manifest("plain"),
            "tests/plain.rs": "#[test] fn plain() {}\n",
            ".github/scripts/ci_wiring/discover.py": SCRIPT.read_text(),
        })
        self.addCleanup(directory.cleanup)
        with self.assertRaisesRegex(discover.WiringError, "no test target reads"):
            discover.wiring_tests(root)
        done = subprocess.run([sys.executable, "-I", str(root / ".github/scripts/ci_wiring/discover.py")],
                              cwd=root, capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 1)
        self.assertIn("no test target reads", done.stderr)
        self.assertEqual(done.stdout, "")


class TheLibrarySetOfThisRepository(unittest.TestCase):
    def test_it_names_the_modules_that_read_a_marked_file(self):
        modules = discover.library_modules(ROOT)
        for module in ("db::tests::base", "dkim::sign::tests::oversigning", "dkim::sign::tests::headers::wire",
                       "cli::serve::tests::limits", "cli::init::compose::panel_package::tests::docs"):
            self.assertIn(module, modules)
        self.assertNotIn("antispam::attachments::archive::tests::base", modules)

    def test_the_flag_prints_the_same_modules_one_per_line(self):
        done = subprocess.run([sys.executable, "-I", str(SCRIPT), "--lib"], cwd=ROOT, capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.split("\n")[:-1], discover.library_modules(ROOT))


class TheLibraryRules(unittest.TestCase):
    def modules(self, files):
        directory, root = tree({"src/lib.rs": "", **files})
        self.addCleanup(directory.cleanup)
        return discover.library_modules(root)

    def test_an_include_of_a_marked_file_counts(self):
        modules = self.modules({
            "src/lib.rs": "mod reader;\n",
            "src/reader.rs": 'const D: &str = include_str!("../docs/cli.md");\n',
        })
        self.assertEqual(modules, ["reader"])

    def test_a_concat_of_literals_is_the_argument_of_the_include(self):
        modules = self.modules({
            "src/lib.rs": "mod reader;\n",
            "src/reader.rs": 'const D: &str = include_str!(concat!("../", "docs/cli.md"));\n',
        })
        self.assertEqual(modules, ["reader"])

    def test_a_plain_include_next_to_a_marked_literal_is_not_a_read(self):
        self.assertFalse(discover.reads_marked_file('include_str!("plain.txt"); const DOC: &str = "docs/cli.md";\n'))

    def test_a_crate_root_that_reads_a_marked_file_fails(self):
        with self.assertRaisesRegex(discover.WiringError, "src/lib.rs is a crate root that reads a marked file"):
            self.modules({"src/lib.rs": 'const D: &str = include_str!("../docs/cli.md");\n'})

    def test_a_manifest_dir_with_a_marked_literal_counts(self):
        modules = self.modules({
            "src/lib.rs": "mod reader;\n",
            "src/reader.rs": 'let p = concat!(env!("CARGO_MANIFEST_DIR"), "/docs/x.md");\n',
        })
        self.assertEqual(modules, ["reader"])

    def test_manifest_dir_in_a_comment_does_not_make_a_file_a_reader(self):
        self.assertFalse(discover.reads_marked_file('// CARGO_MANIFEST_DIR\nconst D: &str = "docs/x.md";\n'))

    def test_include_bytes_counts_as_a_marked_file_read(self):
        self.assertTrue(discover.reads_marked_file('const D: &[u8] = include_bytes!("../docs/cli.md");\n'))

    def test_a_plain_mention_of_a_marker_does_not_count(self):
        with self.assertRaisesRegex(discover.WiringError, "no library file reads"):
            self.modules({"src/lib.rs": "mod mention;\n", "src/mention.rs": 'let files = ["docs/x.js"];\n'})

    def test_a_comment_does_not_count(self):
        with self.assertRaisesRegex(discover.WiringError, "no library file reads"):
            self.modules({
                "src/lib.rs": "mod commented;\n",
                "src/commented.rs": '// include_str!("../docs/a.md")\n',
            })

    def test_the_module_path_follows_the_declarations_including_mod_rs_and_inline_modules(self):
        modules = self.modules({
            "src/lib.rs": "mod outer;\n",
            "src/outer/mod.rs": "mod leaf;\n",
            "src/outer/leaf.rs": 'const D: &str = include_str!("../../../docs/cli.md");\n',
        })
        self.assertEqual(modules, ["outer::leaf"])
        modules = self.modules({
            "src/lib.rs": "mod wrap { mod inner; }\n",
            "src/wrap/inner.rs": 'const D: &str = include_str!("../../docs/cli.md");\n',
        })
        self.assertEqual(modules, ["wrap::inner"])

    def test_a_path_attribute_gives_the_declared_module_name_not_the_file_location(self):
        modules = self.modules({
            "src/lib.rs": '#[path = "elsewhere/x.rs"]\nmod x;\n',
            "src/elsewhere/x.rs": 'const D: &str = include_str!("../../docs/cli.md");\n',
        })
        self.assertEqual(modules, ["x"])

    def test_no_reading_file_fails(self):
        with self.assertRaisesRegex(discover.WiringError, "no library file reads"):
            self.modules({"src/plain.rs": "fn plain() {}\n"})


if __name__ == "__main__":
    unittest.main()
