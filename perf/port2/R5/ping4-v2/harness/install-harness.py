#!/usr/bin/env python3
"""Install identical benchmark crates in an archived workspace."""
from hashlib import sha256
from pathlib import Path
import shutil
import sys
import tomllib


harness, workspace = map(Path, sys.argv[1:3])
verify = "--verify" in sys.argv[3:]
selected = [item for item in sys.argv[3:] if item != "--verify"]
manifest = workspace / "Cargo.toml"
workspace_toml = manifest.read_text()
members = tomllib.loads(workspace_toml)["workspace"]["members"]
hashes = []
for name in selected:
    package = f"perf-{name}"
    port = harness / name
    destination = workspace / package
    assert tomllib.loads((port / "Cargo.toml").read_text())["package"]["name"] == package
    files = sorted(p for p in port.rglob("*") if p.is_file() and
                   (p.name == "Cargo.toml" or p.relative_to(port).parts[0] == "src"))
    assert files and any(p.suffix == ".rs" for p in files), port
    current = {p.relative_to(port) for p in files}
    for source in files:
        relative = source.relative_to(port)
        copy = destination / relative
        raw = source.read_bytes()
        if not verify and (not copy.is_file() or copy.read_bytes() != raw):
            copy.parent.mkdir(parents=True, exist_ok=True)
            copy.write_bytes(raw)
        assert copy.read_bytes() == raw, copy
        hashes.append(f"{sha256(raw).hexdigest()}  {package}/{relative}")
    for item in destination.rglob("*"):
        if item.is_file() and item.relative_to(destination) not in current:
            if verify:
                raise RuntimeError(f"unexpected archived benchmark source {item}")
            item.unlink()
    if package not in members:
        if verify:
            raise RuntimeError(f"missing workspace member {package}")
        workspace_toml = workspace_toml.replace("members = [\n", f'members = [\n    "{package}",\n', 1)

if verify:
    out = workspace.parent / "harness-sha256.txt"
    out.write_text("\n".join(hashes) + "\n")
elif manifest.read_text() != workspace_toml:
    manifest.write_text(workspace_toml)
