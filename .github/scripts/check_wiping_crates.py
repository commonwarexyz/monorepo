#!/usr/bin/env python3
"""Check that the wiping cases can reach every crate that names a guard.

A published crate that names Secret, Zeroizing or WipeOnDrop outside of its tests must be a
dependency of commonware-cryptography-wiping. Examples, fuzz targets and tools are not published.

This is only a floor. It does not check that a type or an operation has a case, and it does not see
a secret without a guard or a guard under another name, such as an alias.
"""

import json
import pathlib
import re
import subprocess
import sys

WIPING = "commonware-cryptography-wiping"
GUARD = re.compile(r"\b(Secret|Zeroizing|WipeOnDrop)(::|<)")
COMMENT = re.compile(r"^\s*//.*$", re.MULTILINE)
# A test module ends at the brace with its own indentation, which rustfmt guarantees.
TESTS = re.compile(
    r"^( *)#\[cfg\((all\()?test\b[^\n]*\]\n( *#[^\n]*\n)*\1(pub(\(\w+\))? )?mod \w+ \{\n.*?^\1\}$",
    re.MULTILINE | re.DOTALL,
)


def names_guard(source):
    """Returns whether a library names a guard outside of its tests, mocks and benchmarks."""
    for path in source.rglob("*.rs"):
        if path.name == "tests.rs" or {"benches", "mocks", "tests"} & set(path.parts):
            continue
        if GUARD.search(TESTS.sub("", COMMENT.sub("", path.read_text()))):
            return True
    return False


def main():
    command = ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"]
    metadata = json.loads(subprocess.check_output(command))
    packages = {package["name"]: package for package in metadata["packages"]}
    covered = {dependency["name"] for dependency in packages[WIPING]["dependencies"]}

    missing = []
    for name, package in sorted(packages.items()):
        # Cargo writes `publish = false` as an empty list of registries.
        if package["publish"] == [] or name in covered:
            continue
        if names_guard(pathlib.Path(package["manifest_path"]).parent / "src"):
            missing.append(name)

    if missing:
        print("These crates name Secret, Zeroizing or WipeOnDrop outside of their tests,")
        print(f"but {WIPING} does not depend on them:")
        print("\n".join(missing))
        print("Add a case for each type and operation that holds a secret.")
        sys.exit(1)
    print("Every published crate that names Secret, Zeroizing or WipeOnDrop outside of its tests")
    print(f"is a dependency of {WIPING}")


if __name__ == "__main__":
    main()
