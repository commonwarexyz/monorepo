#!/usr/bin/env -S uv run -s

# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""
Plan which CI jobs a pull request needs.

The plan attributes each changed path to the workspace packages it can affect,
closes that set over the dependency graph that Cargo reports, and routes the
result to the jobs and matrix rows listed in .github/ci-plan.toml. A change that
the plan cannot attribute runs everything, and so does a plan that is asked to.

A changed package affects:
  - every package that reaches it through normal or build dependencies, and
  - every package with a dev-dependency on one of those. Its tests, benches and
    examples link the changed code but its library does not, so nothing that
    depends on it is affected through it.

The plan only leaves jobs, matrix rows and test binaries out. It never narrows
the packages of a workspace build, because Cargo would then unify features over
fewer packages and build different code.

Usage
-----
  ./plan_ci.py --base HEAD^1 --head HEAD      # plan for a diff
  ./plan_ci.py --files a/b.rs c/d.toml        # plan for explicit paths
  ./plan_ci.py --full "reason"                # plan that runs everything
Add --explain for a readable report, and --github to write GITHUB_OUTPUT and
GITHUB_STEP_SUMMARY.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

CONFIG = Path(".github/ci-plan.toml")

# Package metadata keys whose edits never alter builds, exports, or dependents.
LOCAL_PACKAGE_KEYS = {
    "categories",
    "description",
    "documentation",
    "homepage",
    "keywords",
    "license",
    "license-file",
    "readme",
    "repository",
}

# Target and lint tables whose edits stay within their package (provided no target path escapes
# the package directory via ".."). Changes to [lib], [features], or any dependency table can
# affect downstream crates or workspace feature unification and therefore run everything.
LOCAL_TARGET_TABLES = {"bin", "bench", "test", "example"}
LOCAL_MANIFEST_TABLES = {"package", "lints", "badges"} | LOCAL_TARGET_TABLES

KNOWN_DEP_KINDS = {"normal", "build", "dev"}
PACKAGE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]+\Z")


@dataclass
class Package:
    name: str
    dir: str
    features: set[str]
    testable: bool
    # (directory of the dependency, kind), for path dependencies inside the workspace.
    deps: list[tuple[str, str]] = field(default_factory=list)
    # Path dependencies pointing outside the workspace or unknown dependency kinds.
    unsupported_deps: list[str] = field(default_factory=list)


def read_packages(meta: dict) -> dict[str, Package]:
    """Reads the workspace members and their path dependencies from cargo metadata."""
    root = Path(meta["workspace_root"]).resolve()
    members = set(meta["workspace_members"])
    packages = {}
    for raw in meta["packages"]:
        if raw["id"] not in members:
            continue
        deps = []
        unsupported = []
        for dep in raw["dependencies"]:
            kind = dep["kind"] or "normal"
            if kind not in KNOWN_DEP_KINDS:
                unsupported.append(f"{raw['name']} has unknown dependency kind {kind!r}")
                continue
            # Optional and platform-specific dependencies count, whatever enables them.
            if dep.get("path") is not None:
                dep_path = Path(dep["path"]).resolve()
                if dep_path.is_relative_to(root):
                    deps.append((dep_path.relative_to(root).as_posix(), kind))
                else:
                    unsupported.append(f"{raw['name']} has external path dependency {dep['path']}")
        packages[raw["name"]] = Package(
            name=raw["name"],
            dir=Path(raw["manifest_path"]).resolve().parent.relative_to(root).as_posix(),
            features=set(raw["features"]),
            testable=any(target["test"] for target in raw["targets"]),
            deps=deps,
            unsupported_deps=unsupported,
        )
    return packages


def workspace_graph_issue(root: Path | None, packages: dict[str, Package]) -> str | None:
    """Returns a reason to fall back to full CI if the workspace graph has unsupported edges."""
    if root is not None:
        root_manifest = root / "Cargo.toml"
        if root_manifest.is_file():
            try:
                parsed = tomllib.loads(root_manifest.read_text())
            except (OSError, tomllib.TOMLDecodeError) as error:
                return f"root Cargo.toml could not be parsed ({error})"
            for table in ("patch", "replace"):
                if table in parsed:
                    return f"root Cargo.toml declares [{table}]"

    by_dir = {package.dir: package.name for package in packages.values()}
    for package in packages.values():
        if not PACKAGE_NAME_RE.match(package.name):
            return f"package name {package.name!r} is not supported"
        if package.unsupported_deps:
            return package.unsupported_deps[0]
        for dep_dir, _ in package.deps:
            if dep_dir not in by_dir:
                return f"{package.name} has non-member path dependency {dep_dir}"
    return None


def load_packages(root: Path) -> dict[str, Package]:
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps", "--offline"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return read_packages(json.loads(out))


def glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Translates a path pattern: "*" stays within a directory and "**" crosses directories."""
    out = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out) + r"\Z")


def owner(path: str, packages: dict[str, Package]) -> str | None:
    """Returns the package whose directory most closely contains the path."""
    best = None
    for package in packages.values():
        if path.startswith(package.dir + "/") and (best is None or len(package.dir) > len(best.dir)):
            best = package
    return best.name if best else None


def _target_paths_stay_local(value: object) -> bool:
    entries = value if isinstance(value, list) else []
    for entry in entries:
        if not isinstance(entry, dict):
            return False
        path = entry.get("path")
        if path is not None:
            if not isinstance(path, str) or Path(path).is_absolute() or ".." in Path(path).parts:
                return False
    return True


def manifest_is_local(old: str | None, new: str | None) -> bool:
    """Returns whether a change to a package manifest stays strictly within its package."""
    if old is None or new is None:
        return False
    try:
        before, after = tomllib.loads(old), tomllib.loads(new)
    except tomllib.TOMLDecodeError:
        return False
    changed = {key for key in before.keys() | after.keys() if before.get(key) != after.get(key)}
    if not (changed <= LOCAL_MANIFEST_TABLES):
        return False
    if "package" in changed:
        old_pkg, new_pkg = before.get("package"), after.get("package")
        if not isinstance(old_pkg, dict) or not isinstance(new_pkg, dict):
            return False
        pkg_changed = {
            key for key in old_pkg.keys() | new_pkg.keys() if old_pkg.get(key) != new_pkg.get(key)
        }
        if not (pkg_changed <= LOCAL_PACKAGE_KEYS):
            return False
    for table in changed & LOCAL_TARGET_TABLES:
        if not _target_paths_stay_local(before.get(table, [])) or not _target_paths_stay_local(
            after.get(table, [])
        ):
            return False
    return True


@dataclass
class Plan:
    full: str | None = None  # why everything runs, if it does
    changed: set[str] = field(default_factory=set)
    components: set[str] = field(default_factory=set)
    affected: set[str] = field(default_factory=set)
    notes: list[str] = field(default_factory=list)


def classify(paths: list[str], packages: dict[str, Package], config: dict, manifests=None) -> Plan:
    """
    Attributes changed paths to packages and components.

    "manifests" maps the path of a changed package manifest to its old and new text.
    """
    plan = Plan()
    rules = [([glob_to_regex(p) for p in rule["paths"]], rule) for rule in config.get("rule", [])]
    manifest_paths = {package.dir + "/Cargo.toml" for package in packages.values()}
    for path in paths:
        rule = next((rule for regexes, rule in rules if any(r.match(path) for r in regexes)), None)
        if rule is not None and rule.get("full"):
            plan.notes.append(f"{path}: runs everything")
            plan.full = plan.full or f"{path} changed"
        elif rule is not None and rule.get("ignore"):
            plan.notes.append(f"{path}: ignored")
        elif rule is not None:
            names = rule.get("packages", [])
            unknown = sorted(set(names) - set(packages))
            if unknown:
                plan.full = plan.full or f"the rule for {path} names unknown packages {unknown}"
            plan.changed.update(names)
            plan.components.update(rule.get("components", []))
            plan.notes.append(f"{path}: {', '.join(names + rule.get('components', []))}")
        elif (package := owner(path, packages)) is not None:
            plan.changed.add(package)
            plan.notes.append(f"{path}: {package}")
            if path in manifest_paths and not manifest_is_local(*(manifests or {}).get(path, (None, None))):
                plan.notes.append(f"{path}: changes dependencies, features or package settings, runs everything")
                plan.full = plan.full or f"{path} changed dependencies, features or package settings"
        else:
            plan.notes.append(f"{path}: no owner, runs everything")
            plan.full = plan.full or f"{path} has no owner"
    return plan


def close(changed: set[str], packages: dict[str, Package]) -> set[str]:
    """Returns the changed packages and every package that links them."""
    by_dir = {package.dir: package.name for package in packages.values()}
    linked: dict[str, set[str]] = {name: set() for name in packages}
    tested: dict[str, set[str]] = {name: set() for name in packages}
    for package in packages.values():
        for dep_dir, kind in package.deps:
            if dep_dir in by_dir:
                (tested if kind == "dev" else linked)[by_dir[dep_dir]].add(package.name)
    affected = set(changed)
    stack = list(changed)
    while stack:
        for dependent in linked[stack.pop()]:
            if dependent not in affected:
                affected.add(dependent)
                stack.append(dependent)
    for name in list(affected):
        affected |= tested[name]
    return affected


def in_scope(scope: dict, plan: Plan, packages: dict[str, Package]) -> bool:
    """Returns whether a scope holds an affected package or component."""
    names = set(scope.get("packages", []))
    unknown = sorted(names - set(packages))
    if unknown:
        raise ValueError(f"scope names unknown packages {unknown}")
    for feature in scope.get("features", []):
        names |= {package.name for package in packages.values() if feature in package.features}
    if scope.get("any-package"):
        names |= set(packages)
    if scope.get("testable"):
        names |= {package.name for package in packages.values() if package.testable}
    return bool(names & plan.affected) or bool(set(scope.get("components", [])) & plan.components)


def row_scope(row: dict, matrix: dict, packages: dict[str, Package]) -> dict:
    """Returns the scope of a matrix row: its own, or the one its matrix derives from the row."""
    if "scope" in row:
        return row["scope"]
    if "by-dir" in matrix:
        names = [package.name for package in packages.values() if package.dir == row[matrix["by-dir"]]]
    elif "by-package" in matrix:
        names = [row[matrix["by-package"]]]
    else:
        # The first key holds a package name, and every key may hold "-p <package>" arguments.
        names = [row[matrix["by-flags"][0]]]
        for key in matrix["by-flags"]:
            words = str(row.get(key, "")).split()
            names += [word for flag, word in zip(words, words[1:]) if flag == "-p"]
    if not names:
        raise ValueError(f"matrix row {row} names no package")
    return {"packages": names}


def set_path(row: dict, path: str, value: object) -> None:
    *parents, last = path.split(".")
    for key in parents:
        row[key] = dict(row[key])
        row = row[key]
    row[last] = value


def route(
    plan: Plan,
    packages: dict[str, Package] | None,
    config: dict,
    *,
    exclude_macos: bool = False,
) -> dict[str, object]:
    """Routes a plan to jobs and matrix rows. A plan that runs everything needs no packages."""
    full = plan.full is not None
    outputs: dict[str, object] = {
        "mode": "full" if full else "selective",
        "reason": plan.full or "",
        # Empty when everything runs, so that those commands stay as they are.
        "test-filter": "" if full else " | ".join(f"package(={name})" for name in sorted(plan.affected)),
    }
    for name, job in config.get("job", {}).items():
        outputs[name] = full or in_scope(job, plan, packages)
    for name, matrix in config.get("matrix", {}).items():
        rows = []
        for row in matrix["rows"]:
            row = dict(row)
            if exclude_macos and str(row.get("os", "")).startswith("macos-"):
                continue
            if not full:
                scope = row_scope(row, matrix, packages)
                if "rest-of" in scope:
                    # The row covers the workspace less some packages, one package at a time.
                    selected = sorted(plan.affected - set(scope["rest-of"]))
                    if not selected:
                        continue
                    set_path(row, scope["narrow"], " ".join(f"-p {name}" for name in selected))
                elif not in_scope(scope, plan, packages):
                    continue
            row.pop("scope", None)
            rows.append(row)
        for axis, values in matrix.get("cross", {}).items():
            rows = [{axis: value, **row} for value in values for row in rows]
        outputs[name] = bool(rows)
        outputs[f"{name}-matrix"] = rows
    return outputs


def git(root: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True, text=True).stdout


def read_change(root: Path, base: str, head: str) -> tuple[list[str], dict]:
    """Returns the paths that differ between two commits, and the manifests among them."""
    # Without rename detection a moved file counts for the package it left as well.
    raw = git(root, "diff", "--name-only", "--no-renames", "-z", base, head, "--")
    paths = [path for path in raw.split("\0") if path]
    manifests = {}
    for path in paths:
        if path.endswith("/Cargo.toml"):
            texts = []
            for rev in (base, head):
                shown = subprocess.run(["git", "show", f"{rev}:{path}"], cwd=root, capture_output=True, text=True)
                texts.append(shown.stdout if shown.returncode == 0 else None)
            manifests[path] = tuple(texts)
    return paths, manifests


def make_plan(
    root: Path,
    config: dict,
    base: str | None,
    head: str,
    files: list[str] | None,
    full: str | None,
    *,
    exclude_macos: bool = False,
):
    if full is not None:
        plan = Plan(full=full)
        return plan, route(plan, None, config, exclude_macos=exclude_macos)
    try:
        packages = load_packages(root)
        issue = workspace_graph_issue(root, packages)
        if issue is not None:
            plan = Plan(full=f"unsupported workspace graph ({issue})")
            return plan, route(plan, None, config, exclude_macos=exclude_macos)
        if files is not None:
            paths, manifests = files, {}
        else:
            paths, manifests = read_change(root, base, head)
    except (OSError, subprocess.CalledProcessError, json.JSONDecodeError, KeyError) as error:
        # Without the graph or the diff nothing can be left out.
        plan = Plan(full=f"the change could not be read ({error})")
        return plan, route(plan, None, config, exclude_macos=exclude_macos)
    plan = classify(paths, packages, config, manifests)
    plan.affected = close(plan.changed, packages)
    return plan, route(plan, None if plan.full else packages, config, exclude_macos=exclude_macos)


def render(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        # GITHUB_OUTPUT "key=value" lines must be single-line.
        return " ".join(value.splitlines())
    return json.dumps(value, separators=(",", ":"))


def summary(plan: Plan, outputs: dict[str, object]) -> str:
    lines = [f"### CI plan: {outputs['mode']}", ""]
    if plan.full:
        lines += [f"Everything runs: {render(plan.full)}.", ""]
    else:
        lines += [f"Changed packages: {', '.join(sorted(plan.changed)) or 'none'}", ""]
        lines += [f"Affected packages ({len(plan.affected)}): {', '.join(sorted(plan.affected)) or 'none'}", ""]
    lines += ["| job | runs |", "| --- | --- |"]
    for key, value in outputs.items():
        if isinstance(value, bool):
            rows = outputs.get(f"{key}-matrix")
            count = f" ({len(rows)} rows)" if isinstance(rows, list) else ""
            lines.append(f"| {key} | {'yes' if value else 'no'}{count} |")
    lines += ["", "<details><summary>Changed paths</summary>", ""]
    lines += [f"- {render(note)}" for note in plan.notes]
    lines += ["", "</details>", ""]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--config", type=Path)
    parser.add_argument("--base")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--files", nargs="*")
    parser.add_argument("--full", metavar="REASON")
    parser.add_argument("--exclude-macos", action="store_true")
    parser.add_argument("--explain", action="store_true")
    parser.add_argument("--github", action="store_true")
    args = parser.parse_args()
    if args.full is None and args.files is None and args.base is None:
        parser.error("one of --base, --files or --full is required")

    config = tomllib.loads((args.config or args.root / CONFIG).read_text())
    plan, outputs = make_plan(
        args.root,
        config,
        args.base,
        args.head,
        args.files,
        args.full,
        exclude_macos=args.exclude_macos,
    )
    lines = [f"{key}={render(value)}" for key, value in outputs.items()]
    if args.github:
        with open(os.environ["GITHUB_OUTPUT"], "a") as file:
            file.write("\n".join(lines) + "\n")
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as file:
            file.write(summary(plan, outputs))
    print(summary(plan, outputs) if args.explain else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
