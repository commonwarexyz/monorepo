#!/usr/bin/env -S uv run -s

# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""
Tests of plan_ci.py against this repository and synthetic graph fixtures.

Usage
-----
  ./test_plan_ci.py                  # hermetic tests
  PLAN_ORACLE=1 ./test_plan_ci.py    # also compare the dependency closure with cargo tree
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import plan_ci  # noqa: E402

ROOT = Path(os.environ.get("PLAN_ROOT", Path(__file__).resolve().parents[2]))
CONFIG = tomllib.loads(Path(os.environ.get("PLAN_CONFIG", ROOT / plan_ci.CONFIG)).read_text())
PACKAGES = plan_ci.load_packages(ROOT)


def plan_for(paths, manifests=None):
    plan = plan_ci.classify(paths, PACKAGES, CONFIG, manifests)
    plan.affected = plan_ci.close(plan.changed, PACKAGES)
    return plan, plan_ci.route(plan, None if plan.full else PACKAGES, CONFIG)


class Paths(unittest.TestCase):
    def test_patterns(self):
        match = lambda pattern, path: bool(plan_ci.glob_to_regex(pattern).match(path))  # noqa: E731
        self.assertTrue(match("*.md", "README.md"))
        self.assertFalse(match("*.md", "storage/README.md"))
        self.assertTrue(match(".github/**", ".github/workflows/fast.yml"))
        self.assertTrue(match("pipeline/**/*.md", "pipeline/minimmit/minimmit.md"))
        self.assertFalse(match("justfile", "allocator/justfile"))

    def test_nested_packages_own_their_files(self):
        owner = lambda path: plan_ci.owner(path, PACKAGES)  # noqa: E731
        self.assertEqual(owner("cryptography/src/lib.rs"), "commonware-cryptography")
        self.assertEqual(owner("cryptography/curve25519/src/lib.rs"), "commonware-cryptography-curve25519")
        self.assertEqual(owner("cryptography/curve25519/fuzz/Cargo.toml"), "commonware-cryptography-curve25519-fuzz")
        self.assertEqual(owner("allocator/bcmalloc/cabi/src/lib.rs"), "commonware-allocator-bcmalloc-cabi")
        self.assertEqual(owner("allocator/justfile"), "commonware-allocator")
        self.assertIsNone(owner("docs/index.html"))

    def test_every_tracked_file_is_attributed(self):
        files = plan_ci.git(ROOT, "ls-files", "-z").split("\0")
        manifests = {package.dir + "/Cargo.toml" for package in PACKAGES.values()}
        for path in filter(None, files):
            if path in manifests:
                continue
            plan = plan_ci.classify([path], PACKAGES, CONFIG)
            self.assertNotIn("no owner", plan.notes[0], path)

    def test_documents_inside_a_package_belong_to_it(self):
        # Several crates embed their README in their documentation.
        plan, _ = plan_for(["math/README.md"])
        self.assertEqual(plan.changed, {"commonware-math"})

    def test_rules(self):
        plan, outputs = plan_for([".github/benchmark-tracking.toml"])
        self.assertEqual(plan.changed, {"commonware-bench"})
        self.assertTrue(outputs["benchmark-tracking"])
        plan, outputs = plan_for(["allocator/bcmalloc/benchmarks.json"])
        self.assertEqual(
            plan.changed,
            {
                "commonware-allocator",
                "commonware-allocator-bcmalloc-bench",
                "commonware-allocator-bcmalloc-bench-data",
            },
        )
        self.assertTrue(outputs["bcmalloc"])
        self.assertIsNotNone(plan_for([".github/workflows/fast.yml"])[0].full)
        self.assertIsNotNone(plan_for(["Cargo.lock"])[0].full)
        self.assertIsNotNone(plan_for([".config/nextest.toml"])[0].full)
        self.assertIsNotNone(plan_for(["nextest.toml"])[0].full)
        self.assertIsNotNone(plan_for(["new-directory/file"])[0].full)
        plan, outputs = plan_for(["README.md", "docs/index.html", "LICENSE-MIT"])
        self.assertIsNone(plan.full)
        self.assertFalse(outputs["rust"])
        plan, outputs = plan_for(["sol/src/Simplex.sol"])
        self.assertTrue(outputs["forge"])
        self.assertFalse(outputs["rust"])
        plan, _ = plan_for(["sol/fuzz/src/main.rs"])
        self.assertEqual(plan.changed, {"commonware-sol-fuzz"})


class Manifests(unittest.TestCase):
    OLD = '[package]\nname = "a"\nversion = "0.1.0"\n[dependencies]\nb = { workspace = true }\n'

    def test_local_target_and_descriptive_edits_stay_local(self):
        new = self.OLD + '[[bench]]\nname = "x"\nharness = false\n'
        self.assertTrue(plan_ci.manifest_is_local(self.OLD, new))
        desc = self.OLD + 'description = "updated"\n'
        # Put description inside [package]
        old_pkg = '[package]\nname = "a"\ndescription = "old"\n[dependencies]\nb = { workspace = true }\n'
        new_pkg = '[package]\nname = "a"\ndescription = "new"\n[dependencies]\nb = { workspace = true }\n'
        self.assertTrue(plan_ci.manifest_is_local(old_pkg, new_pkg))
        self.assertFalse(plan_ci.manifest_is_local(self.OLD, desc))

    def test_structural_package_lib_dep_feature_and_escape_edits_run_full(self):
        new_dep = self.OLD.replace("{ workspace = true }", '{ workspace = true, features = ["mocks"] }')
        self.assertFalse(plan_ci.manifest_is_local(self.OLD, new_dep))
        self.assertFalse(plan_ci.manifest_is_local(self.OLD, self.OLD + '[features]\nx = []\n'))
        self.assertFalse(plan_ci.manifest_is_local(self.OLD, self.OLD + '[lib]\nproc-macro = true\n'))
        self.assertFalse(
            plan_ci.manifest_is_local(self.OLD, self.OLD.replace('name = "a"', 'name = "renamed"'))
        )
        self.assertFalse(
            plan_ci.manifest_is_local(self.OLD, self.OLD.replace('version = "0.1.0"', 'version = "0.2.0"'))
        )
        self.assertFalse(
            plan_ci.manifest_is_local(self.OLD, self.OLD + '[[bench]]\nname = "x"\npath = "../outside.rs"\n')
        )
        self.assertFalse(plan_ci.manifest_is_local(self.OLD, "not valid toml = ["))
        self.assertFalse(plan_ci.manifest_is_local(None, self.OLD))

    def test_plan(self):
        path = "glue/Cargo.toml"
        self.assertIsNotNone(plan_for([path])[0].full)
        new = self.OLD + '[[bench]]\nname = "x"\n'
        plan, _ = plan_for([path], {path: (self.OLD, new)})
        self.assertIsNone(plan.full)
        self.assertEqual(plan.changed, {"commonware-glue"})


class GraphSafety(unittest.TestCase):
    def test_current_workspace_has_no_unsupported_graph_shapes(self):
        self.assertIsNone(plan_ci.workspace_graph_issue(ROOT, PACKAGES))

    def test_unsupported_graph_shapes_force_full(self):
        pkg_a = plan_ci.Package("a", "a", set(), True, deps=[("outside", "normal")])
        self.assertIsNotNone(plan_ci.workspace_graph_issue(None, {"a": pkg_a}))
        pkg_b = plan_ci.Package("b", "b", set(), True, unsupported_deps=["external path"])
        self.assertIsNotNone(plan_ci.workspace_graph_issue(None, {"b": pkg_b}))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text('[workspace]\nmembers = []\n[patch.crates-io]\nfoo = { path = "x" }\n')
            self.assertIsNotNone(plan_ci.workspace_graph_issue(root, {}))

    def test_render_flattens_multiline_strings(self):
        self.assertEqual(plan_ci.render("line1\nline2\r\nline3"), "line1 line2 line3")


class Closure(unittest.TestCase):
    def test_synthetic_dev_terminal_and_chain_invariants(self):
        # B -> A (dev), C -> A (normal), D -> B (build), E -> D (normal), F -> E (dev), G -> F (normal)
        # Also cycle H <-> I (dev) and dual edge J -> B (both dev and normal), K -> J (normal).
        pkgs = {
            "b": plan_ci.Package("b", "b", set(), True, deps=[]),
            "a": plan_ci.Package("a", "a", set(), True, deps=[("b", "dev")]),
            "c": plan_ci.Package("c", "c", set(), True, deps=[("a", "normal")]),
            "d": plan_ci.Package("d", "d", set(), True, deps=[("b", "build")]),
            "e": plan_ci.Package("e", "e", set(), True, deps=[("d", "normal")]),
            "f": plan_ci.Package("f", "f", set(), True, deps=[("e", "dev")]),
            "g": plan_ci.Package("g", "g", set(), True, deps=[("f", "normal")]),
            "h": plan_ci.Package("h", "h", set(), True, deps=[("i", "dev")]),
            "i": plan_ci.Package("i", "i", set(), True, deps=[("h", "dev")]),
            "j": plan_ci.Package("j", "j", set(), True, deps=[("b", "dev"), ("b", "normal")]),
            "k": plan_ci.Package("k", "k", set(), True, deps=[("j", "normal")]),
        }
        # Editing B reaches D -> E -> F (dev) and J -> K (normal) and A (dev), but NOT C or G.
        self.assertEqual(plan_ci.close({"b"}, pkgs), {"b", "a", "d", "e", "f", "j", "k"})
        # Dev cycle terminates cleanly.
        self.assertEqual(plan_ci.close({"h"}, pkgs), {"h", "i"})

    def test_dev_dependents_end_the_walk(self):
        # Four crates use commonware-bench in their benches, and nothing links those benches.
        self.assertEqual(
            plan_ci.close({"commonware-bench"}, PACKAGES),
            {
                "commonware-bench",
                "commonware-cryptography",
                "commonware-runtime",
                "commonware-storage",
                "commonware-utils",
            },
        )

    def test_leaf(self):
        self.assertEqual(plan_ci.close({"commonware-storage-fuzz"}, PACKAGES), {"commonware-storage-fuzz"})

    def test_storage_leaves_its_dependencies_out(self):
        affected = plan_ci.close({"commonware-storage"}, PACKAGES)
        self.assertLessEqual({"commonware-storage", "commonware-storage-fuzz", "commonware-consensus"}, affected)
        self.assertFalse({"commonware-runtime", "commonware-codec", "commonware-utils"} & affected)

    @unittest.skipUnless(os.environ.get("PLAN_ORACLE"), "set PLAN_ORACLE=1 to compare with cargo tree")
    def test_matches_cargo_tree(self):
        def tree(name, edges):
            out = subprocess.run(
                ["cargo", "tree", "--workspace", "--locked", "-i", name, "-e", edges, "--all-features"]
                + ["--target", "all", "--prefix", "none", "--format", "{p}"],
                cwd=ROOT,
                check=True,
                capture_output=True,
                text=True,
            ).stdout
            return {line.split(" ")[0] for line in out.splitlines()} & set(PACKAGES)

        for name in PACKAGES:
            affected = plan_ci.close({name}, PACKAGES)
            self.assertLessEqual(tree(name, "normal,build"), affected, name)
            self.assertLessEqual(affected, tree(name, "normal,build,dev"), name)


class Routes(unittest.TestCase):
    def test_everything(self):
        outputs = plan_ci.route(plan_ci.Plan(full="test"), None, CONFIG)
        self.assertEqual(outputs["test-filter"], "")
        for name, value in outputs.items():
            if isinstance(value, bool):
                self.assertTrue(value, name)
        for name, matrix in CONFIG["matrix"].items():
            cross = 1
            for values in matrix.get("cross", {}).values():
                cross *= len(values)
            self.assertEqual(len(outputs[f"{name}-matrix"]), len(matrix["rows"]) * cross)
            self.assertFalse(any("scope" in row for row in outputs[f"{name}-matrix"]))

    def test_every_row_has_a_scope(self):
        for matrix in CONFIG["matrix"].values():
            for row in matrix["rows"]:
                scope = plan_ci.row_scope(dict(row), matrix, PACKAGES)
                self.assertLessEqual(set(scope.get("packages", [])), set(PACKAGES), row)
                self.assertLessEqual(set(scope.get("rest-of", [])), set(PACKAGES), row)

    def test_storage(self):
        _, outputs = plan_for(["storage/src/lib.rs"])
        self.assertIn("package(=commonware-storage)", outputs["test-filter"])
        self.assertNotIn("commonware-runtime)", outputs["test-filter"])
        self.assertNotIn("commonware-codec)", outputs["test-filter"])
        self.assertFalse(outputs["miri"] or outputs["loom"] or outputs["bcmalloc"])
        self.assertTrue(outputs["conformance"] and outputs["forge"] and outputs["benchmark-tracking"])
        self.assertEqual(
            {row["fuzz_dir"] for row in outputs["fuzz-matrix"]},
            {"storage/fuzz", "consensus/fuzz", "clearing/fuzz", "coding/fuzz"},
        )
        partitions = {row["partition"]["name"] for row in outputs["build-matrix"]}
        self.assertEqual(partitions, {"rest"})
        self.assertTrue(all(row["partition"]["args"].startswith("-p ") for row in outputs["build-matrix"]))
        self.assertTrue(any(row.get("no-std") for row in outputs["tests-subset-matrix"]))

    def test_a_fuzz_package_has_no_tests(self):
        _, outputs = plan_for(["codec/fuzz/fuzz_targets/x.rs"])
        self.assertTrue(outputs["rust"])
        self.assertFalse(outputs["tests"])
        self.assertEqual([row["fuzz_dir"] for row in outputs["fuzz-matrix"]], ["codec/fuzz"])

    def test_exclude_macos_drops_macos_rows_in_full_and_selective_modes(self):
        full_all = plan_ci.route(plan_ci.Plan(full="test"), None, CONFIG, exclude_macos=False)
        full_pr = plan_ci.route(plan_ci.Plan(full="test"), None, CONFIG, exclude_macos=True)
        self.assertEqual(len(full_all["fuzz-matrix"]), 32)
        self.assertEqual(len(full_pr["fuzz-matrix"]), 31)
        self.assertEqual(len(full_all["tests-subset-matrix"]), 25)
        self.assertEqual(len(full_pr["tests-subset-matrix"]), 23)
        for key in ("fuzz-matrix", "tests-subset-matrix"):
            self.assertFalse(any(str(row.get("os", "")).startswith("macos-") for row in full_pr[key]), key)

        for path in ("runtime/src/lib.rs", "allocator/src/lib.rs", "simd/src/lib.rs"):
            plan = plan_ci.classify([path], PACKAGES, CONFIG)
            plan.affected = plan_ci.close(plan.changed, PACKAGES)
            with_mac = plan_ci.route(plan, PACKAGES, CONFIG, exclude_macos=False)
            no_mac = plan_ci.route(plan, PACKAGES, CONFIG, exclude_macos=True)
            for key in ("fuzz-matrix", "tests-subset-matrix"):
                self.assertFalse(any(str(row.get("os", "")).startswith("macos-") for row in no_mac[key]), (path, key))
            self.assertTrue(
                any(
                    str(row.get("os", "")).startswith("macos-")
                    for key in ("fuzz-matrix", "tests-subset-matrix")
                    for row in with_mac[key]
                ),
                path,
            )


class Workflows(unittest.TestCase):
    """The plan repeats a few lists that the workflows and other files hold."""

    def test_miri_packages(self):
        text = (ROOT / ".github/workflows/slow.yml").read_text()
        lines = [line for line in text.splitlines() if re.search(r"just (-f \S+ )?(miri|miri-lenient|bcmalloc-miri)\b", line)]
        named = set(re.findall(r"-p (\S+)", " ".join(lines)))
        if any("bcmalloc-miri" in line for line in lines):
            named.add("commonware-allocator")
        self.assertEqual(named, set(CONFIG["job"]["miri"]["packages"]))

    def test_tracked_benchmarks(self):
        tracking = tomllib.loads((ROOT / ".github/benchmark-tracking.toml").read_text())
        named = {package["name"] for package in tracking["packages"]} | {"commonware-bench"}
        self.assertEqual(named, set(CONFIG["job"]["benchmark-tracking"]["packages"]))

    def test_fuzz_rows_cover_the_fuzz_packages(self):
        rows = {row["fuzz_dir"] for row in CONFIG["matrix"]["fuzz"]["rows"]}
        fuzz = {package.dir for package in PACKAGES.values() if package.dir.endswith("/fuzz")}
        # sol/fuzz generates inputs for the contract tests, which forge.yml runs.
        self.assertEqual(rows, fuzz - {"sol/fuzz"})


if __name__ == "__main__":
    unittest.main()
