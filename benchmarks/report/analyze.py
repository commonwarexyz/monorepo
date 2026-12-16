"""Read the benchmark programs' output, validate it, and normalize to microseconds."""

from collections import defaultdict
from pathlib import Path
from statistics import median
import csv
import hashlib
import json
import math
import os

ROOT = Path(__file__).resolve().parents[1]
RAW = Path(os.environ.get("BENCH_RAW", ROOT / "raw"))
OUT = Path(os.environ.get("BENCH_OUT", ROOT / "out"))
HOSTS = ("c8a", "c8g")
SIZES = ("128f", "128s", "192f", "192s", "256f", "256s")
WOTS = ("w16", "w256", "w512", "w256_balanced", "w256_192", "w256_256")
HASHES = ("BLAKE3", "SHA-256", "SHA3-256")
SIG = ("keygen", "sign", "verify")
KEM = ("keygen", "encaps", "decaps")
ML = ("Commonware", "AWS-LC", "RustCrypto")
CW = "Commonware"
BUILDS = ("portable", "native")


def size(n):
    for k, u in [(1048576, "MiB"), (1024, "KiB")]:
        if n >= k and n % k == 0:
            return f"{n // k} {u}"
    return f"{n} B"


def load(path):
    if path.suffix == ".jsonl":
        return [json.loads(x) for x in path.read_text().splitlines() if x.strip()]
    return json.loads(path.read_text())


def keyed(rows, expected):
    out = {r["variant"]: r for r in rows}
    assert len(out) == len(rows) and set(out) == set(expected), (list(out), expected)
    return out


def valid(n):
    return isinstance(n, (float, int)) and math.isfinite(n) and n > 0


def read(host, build="portable"):
    d = RAW / host
    if build == "native":
        d = d / "native"
    res = {}

    def add(fam, key, method, value):
        assert valid(value), (fam, key, method, value)
        row = res.setdefault((fam, key), {})
        assert method not in row, (fam, key, method)
        row[method] = value

    def has(*files):
        return all((d / k).exists() for k in files)

    def data(f):
        return load(d / f)

    def expand(fam, method, rows, variants, ops=SIG):
        rows = keyed(rows, variants)
        for var in variants:
            for op in ops:
                add(fam, var + "/" + op, method, rows[var][op + "_us"])

    for fam, file, stem, params, ops in [
        ("ML-DSA", "mldsa.json", "ml_dsa_", [44, 65, 87], SIG),
        ("ML-KEM", "mlkem.json", "ml_kem_", [512, 768, 1024], KEM),
    ]:
        if has(file):
            obj = data(file)
            for method, k in zip(ML, ("commonware", "aws_lc_rs", "rustcrypto")):
                expand(fam, method, obj[k], [stem + str(p) for p in params], ops)
    if has("fndsa_rust.json"):
        obj = data("fndsa_rust.json")
        for k, m in [("commonware", CW), ("fn_dsa", "fn-dsa")]:
            expand("FN-DSA", m, obj[k], ["falcon_512", "falcon_1024"])
    if has("fndsa_pqclean.jsonl"):
        expand(
            "FN-DSA", "PQClean Falcon", data("fndsa_pqclean.jsonl"), ["falcon_512", "falcon_1024"]
        )
    for file, m in [
        ("faest_cw.json", CW),
        ("faest_opt.jsonl", "faest-arch-opt"),
        ("faest_ref.jsonl", "faest-ref"),
    ]:
        if has(file):
            expand("FAEST", m, data(file), [f"faest_{p}{s}" for s in SIZES for p in ("", "em_")])
    slh = [a + "_" + s for s in SIZES for a in ("sha2", "shake")]
    if has("slhdsa_rust.json"):
        obj = data("slhdsa_rust.json")
        expand("SLH-DSA", CW, obj["commonware"], slh + ["blake3_" + s for s in SIZES])
        expand("SLH-DSA", "RustCrypto", obj["rustcrypto"], slh)
    if has("slhdsa_pqclean.jsonl"):
        expand("SLH-DSA", "PQClean SPHINCS+", data("slhdsa_pqclean.jsonl"), slh)
    if has("wotsc.json"):
        obj = data("wotsc.json")
        for k, m in zip(("blake3", "sha256", "sha3"), HASHES):
            expand("WOTS+C", m, obj[k], WOTS, SIG + ("batch_verify_per_sig",))
    if has("aes_rust.json"):
        r = data("aes_rust.json")
        assert len(r) == 9
        for bits in (128, 192, 256):
            for op in ("ecb_64kb", "ctr_64kb", "batch256x128b"):
                k = f"aes{bits}_{op}_us"
                for tag, m in [("commonware", CW), ("rustcrypto", "RustCrypto")]:
                    add("AES", f"{bits}/{op}", m, r[k][tag])
                if has("aes_openssl.json"):
                    add("AES", f"{bits}/{op}", "OpenSSL", data("aes_openssl.json")[k])
    if has("keccak.json"):
        obj = data("keccak.json")
        assert len(obj["hashes"]) == 12
        ref = (
            {(r["algorithm"], r["input"], r["output"]): r for r in data("keccak_openssl.jsonl")}
            if has("keccak_openssl.jsonl")
            else {}
        )
        assert not ref or len(ref) == 12
        for r in obj["hashes"]:
            alg, n, k = r["algorithm"], r["input"], r["output"]
            msg = bytes((i * 37 + 13) & 255 for i in range(n))
            digest = {
                "SHA3-256": hashlib.sha3_256,
                "SHA3-512": hashlib.sha3_512,
                "SHAKE128": hashlib.shake_128,
                "SHAKE256": hashlib.shake_256,
            }[alg](msg)
            expected = digest.hexdigest(k) if alg.startswith("SHAKE") else digest.hexdigest()
            assert r["hex"] == expected and len(expected) == 2 * k
            key = f"{alg}/{n}/{k}"
            add("Keccak", key, CW, r["commonware_us"])
            add("Keccak", key, "RustCrypto", r["rustcrypto_us"])
            if ref:
                z = ref[alg, n, k]
                assert z["hex"] == expected
                add("Keccak", key, "OpenSSL", z["openssl_us"])
        p = obj["permutation"]
        for name in ("one", "scalar"):
            add("Keccak-f[1600]", name, CW, p[name + "_us"])
        for name in ["vector"] + (["hybrid"] if host == "c8g" else []):
            row = p[name]
            assert row["states"] == (8 if host == "c8a" else (3 if name == "hybrid" else 2))
            assert math.isclose(row["time_us"] / row["states"], row["per_state_us"])
            add("Keccak-f[1600]", f"{name}/{row['states']}", CW, row["per_state_us"])
    if has("b3_single.json"):
        obj = data("b3_single.json")
        assert obj["arch"] == dict(c8a="x86_64", c8g="aarch64")[host]

        def b3(key, r):
            for col, m in [
                ("cw", "Commonware"),
                ("ref", "blake3"),
                ("ref_rayon", "blake3 / Rayon"),
                ("ref_cw", "blake3 / Strategy"),
                ("servil", "Servil"),
                ("servil_blk", "Servil / blocks"),
                ("servil_pre", "Servil / prepared"),
                ("servil_copy", "Servil / incl. packing"),
                ("servil_slice", "Servil"),
                ("cw_trait", "Commonware / owned"),
                ("cw_generic", "Commonware / general"),
            ]:
                if col + "_us" in r:
                    add("BLAKE3", key, m, r[col + "_us"])
                    if col + "_gbps" in r:
                        assert math.isclose(
                            r[col + "_gbps"], r.get("len", 16384) / (1000 * r[col + "_us"])
                        )

        assert len(obj["single_shot"]) == 12 and len(obj["qmdb_parts"]) == 6
        for r in obj["single_shot"]:
            b3("hash/" + str(r["len"]), r)
        for r in obj["qmdb_parts"]:
            b3("parts/" + r["shape"], r)
        for r in obj["hash_many_64"]:
            assert r["count"] == 64
            b3("batch/" + str(r["len"]), r)
        b3("packed/64", obj["hash_pairs_64"])
        b3("xof/16384", obj["xof_16k"])
    if has("b3_parallel.json"):
        files = ["b3_parallel.json"] + [
            f"b3_parallel_{i}.json" for i in [2, 3] if has(f"b3_parallel_{i}.json")
        ]
        if build == "portable":
            assert len(files) == 3
        for op, stem in [("parallel_hash_across", "across/"), ("parallel_hash_many", "parallel/")]:
            groups = [data(f)[op] for f in files]
            for rows in zip(*groups, strict=True):
                assert len({r["len"] for r in rows}) == 1
                assert all(r.get("count", 128) == 128 for r in rows)
                b3(
                    stem + str(rows[0]["len"]),
                    {k: median(r[k] for r in rows) for k in rows[0] if not k.endswith("_gbps")},
                )
    sha = {
        "sha256": (
            "SHA-256",
            {
                "native": CW,
                "assembly": "Built-in",
                "sha2": "RustCrypto",
                "ring": "ring",
                "aws_lc": "AWS-LC",
            },
        ),
        "sha512": (
            "SHA-512",
            {
                "commonware": CW,
                "builtin": "Built-in",
                "rustcrypto": "RustCrypto",
                "aws_lc": "AWS-LC",
            },
        ),
        "sha3": (
            "SHA3-256",
            {"commonware": CW, "sha3": "RustCrypto", "tiny_keccak": "tiny-keccak"},
        ),
    }
    for prefix, (family, columns) in sha.items():
        for suffix in ("single", "parallel"):
            file = prefix + "_" + suffix + ".json"
            if not has(file):
                continue
            for r in data(file):
                assert set(r["ns"]) == set(columns)
                assert r["count"] in (1, 2, 64, 128) and r["len"] > 0
                for k, m in columns.items():
                    samples = r["ns"][k]
                    assert len(samples) == 6 and all(map(valid, samples))
                    add(family, r["name"], m, median(samples) / 1000)
    if has(*(f"suite-{host}-{i}.csv" for i in [2, 4, 7, 9])):
        groups = defaultdict(list)
        for i in (2, 4, 7, 9):
            with open(d / f"suite-{host}-{i}.csv") as fh:
                rows = list(csv.DictReader(fh))
            assert (
                len(rows) == 264
                and len({(r["workload"], r["bytes"], r["sample"]) for r in rows}) == 264
            )
            for r in rows:
                assert sorted(r["order"]) == ["0", "1", "2"]
                groups[r["workload"] + "/" + r["bytes"]].append(r)
        assert len(groups) == 22
        for key, rows in groups.items():
            assert len(rows) == 48 and len(set(r["order"] for r in rows)) == 6
            assert all(
                sum(r["order"] == order for r in rows) == 8
                for order in set(r["order"] for r in rows)
            )
            for k, m in [("commonware", CW), ("crc_fast", "crc-fast"), ("crc32c", "crc32c")]:
                add("CRC-32C", key, m, median(float(r[k + "_ns"]) for r in rows) / 1000)
    if has("stream.jsonl"):
        groups = defaultdict(list)
        for r in data("stream.jsonl"):
            k = (r["kind"], r["name"], r.get("bytes", 0), r.get("batch", 1), r.get("peers", 1))
            groups[k].append(r)
        assert len(groups) == 5 + 50 + 64
        for (kind, m, n, width, peers), samples in groups.items():
            assert sorted(r["sample"] for r in samples) == list(
                range(31 if kind == "handshake" else 5)
            )
            assert all(valid(r["us"]) for r in samples)
            if kind == "message":
                assert all(
                    math.isclose(r["send_us"] + r["recv_us"], r["us"]) and r["wire"] > n
                    for r in samples
                )
            for k in ("wire", "l2d", "d2l"):
                if k in samples[0]:
                    assert len({r[k] for r in samples}) == 1
            key = {
                "handshake": "handshake",
                "message": f"message/{n}/{width}",
                "fanout": f"fanout/{n}/{peers}",
            }[kind]
            add("Streams", key, m, median(r["us"] for r in samples))
            if kind == "message":
                for part in ["send", "recv"]:
                    add(
                        "Streams",
                        f"{part}/{n}/{width}",
                        m,
                        median(r[part + "_us"] for r in samples),
                    )
    return res


def combine(build="portable"):
    left, right = (read(h, build) for h in HOSTS)
    result = {}
    for key, v in left.items():
        if key in right and set(v) == set(right[key]):
            result[key] = (v, right[key])
    assert (
        {k for k in left if k[0] != "Keccak-f[1600]"}
        == {k for k in right if k[0] != "Keccak-f[1600]"}
        == {k for k in result if k[0] != "Keccak-f[1600]"}
    )
    return result


def export():
    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / "timings.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["build", "instance", "family", "workload", "implementation", "microseconds"])
        for tune in BUILDS:
            for h in HOSTS:
                if not (RAW / h / "native").is_dir() and tune == "native":
                    continue
                results = read(h, tune)
                for (family, key), row in sorted(results.items()):
                    for impl, us in row.items():
                        w.writerow([tune, h + ".4xlarge", family, key, impl, f"{us:.10f}"])
                print(
                    h, tune, len(results), "workloads,", sum(map(len, results.values())), "timings"
                )


if __name__ == "__main__":
    export()
