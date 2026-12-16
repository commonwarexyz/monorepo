"""Resolve chart labels against the benchmark driver lockfiles and host logs."""

from functools import cache
import tomllib

from analyze import RAW, ROOT

BUILD = "commonware@v2026.12.0"
REV = "80893a698"
PREVIEW = "preview · " + REV
CRATES = {
    "SHA-256": "sha2",
    "SHA-512": "sha2",
    "SHA3-256": "keccak",
    "Keccak": "keccak",
    "CRC-32C": "crc",
    "WOTS+C": "wots-c",
}
BENCH = {
    "SHA-256": "sha256_bench",
    "SHA-512": "sha512_bench",
    "SHA3-256": "sha3_bench",
    "Keccak": "keccak_bench",
    "CRC-32C": "crc_bench",
    "Streams": "stream_bench",
    "BLAKE3": "b3_bench",
}


@cache
def packages(driver):
    path = ROOT / "harnesses" / driver / "Cargo.lock"
    return tomllib.loads(path.read_text())["package"]


@cache
def reference(name):
    values = []
    for machine in ("c8a", "c8g"):
        raw = RAW / machine
        if name == "OpenSSL":
            lines = (raw / "toolchains.txt").read_text().splitlines()
            values.append(next(s.split()[1] for s in lines if s.startswith("OpenSSL ")))
        else:
            lines = (raw / "references.txt").read_text().splitlines()
            values.append(next(s.split()[1] for s in lines if s.startswith(name + " ")))
    assert values[0] == values[1]
    return values[0]


def labels(family, title, legend):
    driver = BENCH.get(family, "pqc_suite")
    suffix = CRATES.get(family, family.lower())
    crate = (
        "commonware-stream-wots-c" if family == "Streams" else "commonware-cryptography-" + suffix
    )
    lock = packages(driver)
    assert any(p["name"] == crate and "source" not in p for p in lock)
    assert REV in (ROOT / "reproduce.sh").read_text()

    def version(name):
        entries = [p["version"] for p in lock if p["name"] == name]
        if len(entries) > 1:
            assert name == "sha3" and "0.12.0" in entries
            return "0.12.0"
        assert len(entries) == 1, (name, entries)
        return entries[0].split("+")[0]

    def ref(method):
        if method == "RustCrypto":
            if family == "Keccak" and title.startswith("Keccak"):
                return "sha3@" + version("sha3") + "|shake@" + version("shake")
            name = {
                "Keccak": "shake" if title.startswith("SHAKE") else "sha3",
                "SHA3-256": "sha3",
                "SHA-256": "sha2",
                "SHA-512": "sha2",
            }.get(family, suffix)
            return name + "@" + version(name)
        if method == "AWS-LC":
            return "aws-lc-rs@" + version("aws-lc-rs")
        if method.startswith("PQClean"):
            return reference("PQClean")[:9]
        if method == "OpenSSL":
            return "v" + reference("OpenSSL")
        if method.startswith("faest-"):
            tag, commit = {
                "faest-arch-opt": ("v3.0.0", "1d8330979"),
                "faest-ref": ("v3.0.4", "67fd7dd20"),
            }[method]
            assert reference(method).startswith(commit)
            return tag
        if method.startswith("Servil"):
            return "blake3-servil@" + version("blake3-servil")
        if method == "blake3 + Rayon":
            return "v" + version("blake3") + " · Rayon " + version("rayon")
        return "v" + version(method)

    if not legend[0].startswith("Commonware"):
        return crate, list(legend), [""] * 3
    detail = {"ML-DSA": "native", "ML-KEM": "native", "FN-DSA": "integer"}.get(family)
    if "Strategy" in legend[0]:
        detail = "Strategy"
    caption = crate + ("  ·  " + detail if detail else "")
    return caption, [BUILD, *legend[1:]], [PREVIEW, *map(ref, legend[1:])]
