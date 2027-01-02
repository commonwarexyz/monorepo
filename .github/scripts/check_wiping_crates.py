#!/usr/bin/env python3
"""Check that the wiping cases can reach every crate that names a guard.

A published crate whose src files spell Secret, Zeroizing or WipeOnDrop, followed by :: or <, must be
an unconditional, non-optional normal or dev dependency of commonware-cryptography-wiping. Lines that
hold only a // comment, items under #[cfg(test)], files called tests.rs and directories called tests,
mocks or benches do not count. An item under #[cfg(test)] whose end is not clear counts. Examples,
fuzz targets and tools are not published.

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
COMMENT = re.compile(r"^[ \t]*//.*\n", re.MULTILINE)
TEST = re.compile(r"( *)#\[cfg\((all\()?test\b.*\]$")
SKIPPED = {"benches", "mocks", "tests", "tests.rs"}


def item_end(lines, start, indent):
    """Returns the line after the item at `start`, or `start` if its end is not clear.

    Like rustfmt, this expects a closing brace at the indentation of its item.
    """
    for index in range(start, len(lines)):
        line = re.sub(r"\s*//.*", "", lines[index])
        if line.endswith("{"):
            for end in range(index + 1, len(lines)):
                if lines[end].startswith(indent + "}"):
                    return end + 1
            return start
        # A comma ends a field, and later the argument of a function.
        if line.endswith((";", "}")) or (index == start and line.endswith(",")):
            return index + 1
        if not line:
            return start
    return start


def without_tests(code):
    """Removes the items under #[cfg(test)]."""
    lines = code.split("\n")
    kept = []
    index = 0
    while index < len(lines):
        attribute = TEST.match(lines[index])
        if not attribute:
            kept.append(lines[index])
            index += 1
            continue
        index += 1
        while index < len(lines) and lines[index].lstrip().startswith("#"):
            index += 1
        index = item_end(lines, index, attribute[1])
    return "\n".join(kept)


def names_guard(source):
    """Returns whether a file below `source` that is not skipped names a guard."""
    for path in source.rglob("*.rs"):
        # The directories above the crate can have any name.
        if SKIPPED & set(path.relative_to(source).parts):
            continue
        if GUARD.search(without_tests(COMMENT.sub("", path.read_text()))):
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
        print("tests, mocks and benches, and are no unconditional, non-optional normal or dev")
        print(f"dependency of {WIPING}:")
        print("\n".join(missing))
        print("Add a case for each type and operation that holds a secret.")
        sys.exit(1)
    print("Every published crate that spells Secret, Zeroizing or WipeOnDrop in src, not counting")
    print("tests, mocks and benches, is an unconditional, non-optional normal or dev dependency of")
    print(WIPING)


if __name__ == "__main__":
    main()
