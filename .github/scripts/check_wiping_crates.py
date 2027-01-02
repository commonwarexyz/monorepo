#!/usr/bin/env python3
"""Check that the wiping cases can reach every crate that names a guard.

A published crate whose src files spell Secret, Zeroizing or WipeOnDrop, followed by :: or <, must be
a normal or dev dependency of commonware-cryptography-wiping. Comments, items under #[cfg(test)],
files called tests.rs and directories called tests, mocks or benches do not count. Examples, fuzz
targets and tools are not published.

This is only a floor. It reads what is declared and not what a build uses. It does not check that a
type or an operation has a case, and it does not see a secret without a guard or a guard under
another name, such as an alias.
"""

import json
import pathlib
import re
import subprocess
import sys

WIPING = "commonware-cryptography-wiping"
GUARD = re.compile(r"\b(Secret|Zeroizing|WipeOnDrop)(::|<)")
COMMENT = re.compile(r"^\s*//.*$", re.MULTILINE)
# An item ends on its first line or at the closing brace with its own indentation, which rustfmt
# guarantees.
TESTS = re.compile(
    r"^( *)#\[cfg\((?:all\()?test\b[^\n]*\]\n(?: *(?:#[^\n]*)?\n)*\1"
    r"(?:[^\n]*[;},]$|.*?^\1[\])}]*(?:[\])}];|\},?)$)",
    re.MULTILINE | re.DOTALL,
)
SKIPPED = {"benches", "mocks", "tests", "tests.rs"}


def names_guard(source):
    """Returns whether a file below `source` that is not skipped names a guard."""
    for path in source.rglob("*.rs"):
        # The directories above the crate can have any name.
        if SKIPPED & set(path.relative_to(source).parts):
            continue
        if GUARD.search(TESTS.sub("", COMMENT.sub("", path.read_text()))):
            return True
    return False


def main():
    command = ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"]
    metadata = json.loads(subprocess.check_output(command))
    packages = {package["name"]: package for package in metadata["packages"]}
    covered = {
        dependency["name"]
        for dependency in packages[WIPING]["dependencies"]
        if dependency["kind"] != "build" and not dependency["optional"] and not dependency["target"]
    }

    missing = []
    for name, package in sorted(packages.items()):
        # Cargo writes `publish = false` as an empty list of registries.
        if package["publish"] == [] or name in covered:
            continue
        if names_guard(pathlib.Path(package["manifest_path"]).parent / "src"):
            missing.append(name)

    if missing:
        print("These published crates spell Secret, Zeroizing or WipeOnDrop in src, not counting")
        print(f"tests, mocks and benches, and are no normal or dev dependency of {WIPING}:")
        print("\n".join(missing))
        print("Add a case for each type and operation that holds a secret.")
        sys.exit(1)
    print("Every published crate that spells Secret, Zeroizing or WipeOnDrop in src, not counting")
    print(f"tests, mocks and benches, is a normal or dev dependency of {WIPING}")


if __name__ == "__main__":
    main()
