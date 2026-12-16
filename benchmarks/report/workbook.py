"""Build the filterable results workbook from the measurements shipped beside it."""

from collections import defaultdict
from statistics import median
import csv
import xlsxwriter
from xlsxwriter.utility import xl_col_to_name
from analyze import HOSTS, CW, RAW, read, size, load, combine
from render import WPROFILE, NAMES

BLUE = "#2424D4"
INK = "#101218"
GRAY = "#525966"
TINT = "#EEF0FF"


def label(fam, key):
    op = key.split("/")[-1]
    first = key.split("/")[0]
    if fam in ("ML-DSA", "ML-KEM"):
        return first.upper().replace("_", "-") + " / " + NAMES[op]
    if fam == "FN-DSA":
        return first.replace("falcon_", "FN-DSA-") + " / " + NAMES[op]
    if fam == "FAEST":
        return (
            first.replace("faest_em_", "FAEST-EM-").replace("faest_", "FAEST-") + " / " + NAMES[op]
        )
    if fam == "SLH-DSA":
        k, p = first.split("_")
        return k.upper() + "-" + p + " / " + NAMES[op]
    if fam == "WOTS+C":
        return (
            WPROFILE[first]
            + " / "
            + ("Batch verify (64), per signature" if op == "batch_verify_per_sig" else NAMES[op])
        )
    if fam == "AES":
        return (
            "AES-"
            + first
            + " / "
            + {
                "ecb_64kb": "4,096 encrypted blocks",
                "ctr_64kb": "CTR, 64 KiB",
                "batch256x128b": "CTR, 256 × 128 B",
            }[op]
        )
    if fam == "Keccak":
        return first + " / " + size(int(key.split("/")[1])) + " → " + size(int(op))
    if fam == "Keccak-f[1600]":
        return (
            {"vector": "Vector", "scalar": "Scalar", "one": "Dispatch", "hybrid": "Hybrid"}[first]
            + (" / " + op + " states" if op != first else "")
            + " / per state"
        )
    if fam == "Streams":
        if first == "handshake":
            return "Handshake / both peers"
        n = size(int(key.split("/")[1]))
        if first == "fanout":
            return "Fanout / " + n + " × " + op + " peers"
        return (
            {"send": "Send", "recv": "Receive", "message": "Send + receive"}[first]
            + " / "
            + n
            + " / batch "
            + op
            + " / per message"
        )
    if fam == "CRC-32C":
        if first == "uniform":
            return "Uniform mix / 0–63 B"
        return (
            {
                "freezer_8_8_8_1": "Pieces 8 + 8 + 8 + 1",
                "checksum": "One buffer",
                "stream_64": "Stream in 64 B steps",
                "rotating_128MiB": "128 MiB scan, per page",
            }[first]
            + " / "
            + size(int(op))
        )
    if first in ["pair", "parts"]:
        return ("Two hashes" if first == "pair" else "Parts") + " / " + op.replace("_", " ") + " B"
    return (
        {
            "stream": "73 B updates",
            "hash": "One message",
            "batch": "64 messages",
            "parallel": "8 workers, 128 messages",
            "across": "8-worker context, one message",
            "packed": "64 packed messages",
            "prefix": "64 suffixes after 128 B",
            "xof": "XOF output",
        }[first]
        + " / "
        + size(int(op))
    )


def checks(h):
    d = RAW / h
    groups = defaultdict(list)
    for i in (1, 2, 3):
        a = d / "mlkem.json" if i == 1 else d / "repeats" / f"mlkem-{i}.json"
        if a.exists():
            for k, m in [("commonware", CW), ("aws_lc_rs", "AWS-LC"), ("rustcrypto", "RustCrypto")]:
                for r in load(a)[k]:
                    for f in ["keygen", "encaps", "decaps"]:
                        groups["ML-KEM", r["variant"] + "/" + f, m].append(r[f + "_us"])
        a = d / "aes_rust.json" if i == 1 else d / "repeats" / f"aes-{i}.json"
        if a.exists():
            for k, r in load(a).items():
                for m, v in r.items():
                    groups[
                        "AES",
                        k[3:-3].replace("_", "/", 1),
                        CW if m == "commonware" else "RustCrypto",
                    ].append(v)
        a = d / ("b3_parallel.json" if i == 1 else f"b3_parallel_{i}.json")
        if a.exists():
            for k, rows in load(a).items():
                for r in rows:
                    for m, n in [
                        ("cw", "Commonware"),
                        ("ref_rayon", "blake3 / Rayon"),
                        ("ref_cw", "blake3 / Strategy"),
                        ("servil_slice", "Servil"),
                        ("servil_blk", "Servil / blocks"),
                        ("servil_pre", "Servil / prepared"),
                        ("ref", "blake3"),
                    ]:
                        if m + "_us" in r:
                            groups[
                                "BLAKE3",
                                ("across/" if k.endswith("across") else "parallel/")
                                + str(r["len"]),
                                n,
                            ].append(r[m + "_us"])
    return {k: r for k, r in groups.items() if len(r) == 3}


def crc_checks(h):
    d = RAW / h
    groups = defaultdict(lambda: defaultdict(list))
    for run in ["primary", "repeat"]:
        for cpu in (2, 4, 7, 9):
            f = d / f"suite-{h}-{cpu}.csv" if run == "primary" else d / "repeats" / f"crc-{cpu}.csv"
            if not f.is_file():
                return []
            with open(f) as fh:
                rs = list(csv.DictReader(fh))
            assert len(rs) == 264
            for r in rs:
                for k, name in [("commonware", CW), ("crc_fast", "crc-fast"), ("crc32c", "crc32c")]:
                    groups[r["workload"] + "/" + r["bytes"], name][run, cpu].append(
                        float(r[k + "_ns"])
                    )
    rows = []
    for (key, m), g in sorted(groups.items()):
        assert len(g) == 8 and all(len(z) == 12 for z in g.values())
        vals = []
        for run in ["primary", "repeat"]:
            samples = [g[run, cpu] for cpu in (2, 4, 7, 9)]
            vals.extend([median(sum(samples, [])), *[median(t) for t in samples]])
        rows.append([h, label("CRC-32C", key), m, *vals, (8, 3)])
    return rows


def write(path):
    portable = combine()
    by_cpu = {h: read(h) for h in HOSTS}
    native = {h: read(h, "native") for h in HOSTS}
    book = xlsxwriter.Workbook(path)
    book.set_properties(
        {
            "title": "Commonware cryptography | c8a + c8g",
            "author": "Commonware benchmarks",
            "comments": "80893a69810b70720f2f46b30d4f0c07b61e8b38",
        }
    )

    def fmt(**args):
        return book.add_format(
            dict(font_name="Calibri", font_size=11, font_color=INK, valign="vcenter") | args
        )

    banner = fmt(bold=True, font_size=17, font_color="#FFFFFF", bg_color=INK, indent=1)
    subtitle = fmt(font_color=GRAY, indent=1, bg_color=TINT)
    heading = fmt(bold=True, font_color="white", bg_color=BLUE, indent=1)
    cells = {}
    for i, bg in enumerate(["#FFFFFF", "#F5F7FA"]):
        for name, attrs in [
            ("txt", {}),
            ("em", dict(bold=True)),
            ("time", dict(num_format="[>=100]#,##0.00;[>=1]0.000;0.000000")),
            ("pct", dict(num_format="+0.0%;-0.0%;0.0%")),
            ("bytes", dict(num_format="#,##0.00")),
        ]:
            cells[name, i] = fmt(bg_color=bg, indent=1, **attrs)
    neg = book.add_format({"font_color": BLUE, "bold": True})

    def table(name, title, note, columns, widths, rows, kinds, width=2):
        ws = book.add_worksheet(name)
        ws.hide_gridlines(2)
        ws.set_zoom(90)
        ws.set_landscape()
        ws.fit_to_pages(1, 0)
        ws.repeat_rows(0, 2)
        ws.set_tab_color(BLUE if name in ["Comparisons", "Timings"] else "#717A91")
        for i, w in enumerate(widths):
            ws.set_column(i, i, w)
        ws.set_row(0, 34)
        ws.set_row(1, 26)
        ws.set_row(2, 27)
        ws.merge_range(0, 0, 0, len(columns) - 1, title, banner)
        ws.merge_range(1, 0, 1, len(columns) - 1, note, subtitle)
        ws.write_row(2, 0, columns, heading)
        ws.freeze_panes(3, width)
        for i, row in enumerate(rows, 3):
            assert len(row) == len(columns) == len(kinds)
            ws.set_row(i, 21)
            for j, (v, kind) in enumerate(zip(row, kinds)):
                f = cells[kind, (i - 3) % 2]
                if isinstance(v, tuple):
                    a, b = v
                    if row[a] is not None and row[b] is not None:
                        ws.write_formula(
                            i,
                            j,
                            "="
                            + xl_col_to_name(a)
                            + str(i + 1)
                            + "/"
                            + xl_col_to_name(b)
                            + str(i + 1)
                            + "-1",
                            f,
                            row[a] / row[b] - 1,
                        )
                    else:
                        ws.write_blank(i, j, None, f)
                else:
                    ws.write(i, j, v, f)
        if rows:
            ws.autofilter(2, 0, 2 + len(rows), len(columns) - 1)
            for col, kind in enumerate(kinds):
                if kind == "pct" and name != "Repeat checks":
                    ws.conditional_format(
                        3,
                        col,
                        2 + len(rows),
                        col,
                        {"type": "cell", "criteria": "<", "value": 0, "format": neg},
                    )
        return ws

    compare = []
    for (fam, key), pair in sorted(portable.items()):
        base = {"WOTS+C": "BLAKE3", "Streams": "W16"}.get(fam, CW)
        if base not in pair[0]:
            continue
        for ref in pair[0]:
            if (
                ref == base
                or (fam == "Streams" and ref.startswith("CUPS"))
                or ref.startswith("Commonware /")
            ):
                continue
            if fam == "AES" and "ecb" not in key:
                continue
            compare.append(
                [
                    fam,
                    label(fam, key),
                    base,
                    ref,
                    pair[0][base],
                    pair[0][ref],
                    (4, 5),
                    pair[1][base],
                    pair[1][ref],
                    (7, 8),
                ]
            )
    table(
        "Comparisons",
        "Commonware cryptography   /   Portable release",
        "Elapsed microseconds per workload. Change = primary ÷ reference − 1. Negative values mean less time. Each row compares one pair.",
        [
            "Family",
            "Workload",
            "Primary",
            "Reference",
            "c8a primary",
            "c8a reference",
            "c8a change",
            "c8g primary",
            "c8g reference",
            "c8g change",
        ],
        [18, 52, 20, 26, 17, 18, 16, 17, 18, 16],
        compare,
        ["em", "txt", "txt", "txt", "time", "time", "pct", "time", "time", "pct"],
    )
    times = []
    for fam, key in sorted(set().union(*(r.keys() for r in by_cpu.values()))):
        values = [r.get((fam, key), {}) for r in (*by_cpu.values(), *native.values())]
        for m in sorted(set().union(*(r.keys() for r in values))):
            times.append([fam, label(fam, key), m] + [r.get(m) for r in values] + [(5, 3), (6, 4)])
    table(
        "Timings",
        "All implementations   /   Time in microseconds",
        "c8a and c8g use runtime CPU dispatch. Tuned columns use target-cpu=native. Blank cells mean the configuration was not measured.",
        [
            "Family",
            "Workload",
            "Implementation",
            "c8a",
            "c8g",
            "c8a tuned",
            "c8g tuned",
            "c8a change",
            "c8g change",
        ],
        [18, 52, 28, 18, 18, 18, 18, 17, 17],
        times,
        ["em", "txt", "txt", "time", "time", "time", "time", "pct", "pct"],
    )
    control = []
    for h in HOSTS:
        for (fam, k, m), samples in sorted(checks(h).items()):
            control.append(
                [
                    h,
                    fam,
                    label(fam, k),
                    m,
                    *samples,
                    median(samples),
                    (max(samples) - min(samples)) / median(samples),
                ]
            )
    table(
        "Repeat checks",
        "Independent processes   /   Time in microseconds",
        "Spread is the range divided by the median. BLAKE3 parallel charts pool three runs. For ML-KEM and AES, runs 2 and 3 check the initial measurement.",
        [
            "EC2",
            "Family",
            "Workload",
            "Implementation",
            "Run 1",
            "Run 2",
            "Run 3",
            "Median",
            "Spread",
        ],
        [14, 15, 50, 26, 18, 18, 18, 18, 16],
        control,
        ["em", "txt", "txt", "txt", "time", "time", "time", "time", "pct"],
    )
    crcs = [row for h in HOSTS for row in crc_checks(h)]
    table(
        "CRC repeats",
        "CRC-32C   /   Nanoseconds per checksum",
        "Each run pools 12 samples on each of four cores. The release charts use the initial run. Change compares the two pooled medians.",
        [
            "EC2",
            "Workload",
            "Implementation",
            "First",
            "CPU 2",
            "CPU 4",
            "CPU 7",
            "CPU 9",
            "Repeat",
            "CPU 2 (2)",
            "CPU 4 (2)",
            "CPU 7 (2)",
            "CPU 9 (2)",
            "Change",
        ],
        [11, 38, 21] + [14] * 11,
        crcs,
        ["em", "txt", "txt"] + ["time"] * 10 + ["pct"],
    )
    wire = []
    for h in HOSTS:
        if not (RAW / h / "stream.jsonl").exists():
            continue
        g = defaultdict(list)
        for r in load(RAW / h / "stream.jsonl"):
            if r["kind"] == "fanout":
                continue
            g[r["name"], r["kind"], r.get("bytes", 0), r.get("batch", 1)].append(r)
        for (name, kind, n, b), vs in sorted(g.items()):
            k = "handshake" if kind == "handshake" else "message/" + str(n) + "/" + str(b)
            u = median(r["us"] for r in vs)
            if kind == "handshake":
                db = median(r["d2l"] for r in vs)
                lb = median(r["l2d"] for r in vs)
                wire.append([h, name, label("Streams", k), u, db, lb, db + lb, None])
            else:
                db = median(r["wire"] for r in vs)
                wire.append([h, name, label("Streams", k), u, db, None, db, db - n])
    table(
        "Stream bytes",
        "Streams   /   Time and wire bytes",
        "WOTS+C authenticates cleartext records. CUPS also encrypts. A handshake includes both directions. Data rows report the cost of one message.",
        [
            "EC2",
            "Protocol",
            "Workload",
            "Elapsed µs",
            "Dialer bytes",
            "Listener bytes",
            "Total bytes",
            "Overhead B",
        ],
        [14, 22, 51, 16, 18, 19, 16, 18],
        wire,
        ["em", "txt", "txt", "time", "bytes", "bytes", "bytes", "bytes"],
    )
    notes = [
        (
            "Revision",
            "80893a69810b70720f2f46b30d4f0c07b61e8b38, merged in Commonware monorepo PR #6331.",
        ),
        (
            "Hosts",
            "One c8a.4xlarge (AMD Zen 5) and one c8g.4xlarge (AWS Graviton4), each with 16 vCPUs.",
        ),
        (
            "Toolchain",
            "Rust 1.100.1, release mode, overflow checks on. The WIP flag includes the native ML variants at this revision.",
        ),
        (
            "Timings",
            "The unit is µs per operation or whole batch. WOTS+C batch verification is per signature in a batch of 64.",
        ),
        (
            "Controls",
            "A tuned value is the same case recompiled for the specific host. A missing value means no separate control ran.",
        ),
        (
            "Signing",
            "The drivers use 32-byte application messages. ML-DSA signs 64 messages per pass. FAEST and WOTS+C sign 16.",
        ),
        (
            "ML-KEM",
            "All decapsulation timings use fresh key and ciphertext pairs. The input preparation runs outside the timer.",
        ),
        (
            "FN-DSA",
            "Commonware signs with integer arithmetic. PQClean Falcon is a related implementation that uses floating point.",
        ),
        (
            "SLH-DSA",
            "The two standard hash suites are compared with RustCrypto and PQClean SPHINCS+ simple. BLAKE3 is a separate suite.",
        ),
        (
            "WOTS+C",
            "Keygen includes the signing table. Sign consumes a fresh prepared key. W16, W256 and W512 use 16-byte nodes.",
        ),
        (
            "AES",
            "Only initialized block encryption appears in Comparisons. The CTR drivers perform different output and counter work.",
        ),
        (
            "Hashes",
            "A batch time covers all inputs. Packed rows use contiguous arrays. Shared-prefix rows time only the suffix work.",
        ),
        (
            "BLAKE3",
            "Servil / prepared starts with packed blocks. The packing-inclusive measurement is separate when available.",
        ),
        (
            "Streams",
            "Handshake and record timings use memory channels. Fanout measures only the sender, with independent key chains.",
        ),
        (
            "Files",
            "README.md describes the methods, caveats and versions. The raw folder contains the original driver outputs.",
        ),
    ]
    table(
        "Guide",
        "Reading the measurements",
        "Commonware  /  16 December 2026",
        ["Topic", "Details"],
        [24, 151],
        notes,
        ["em", "txt"],
        width=1,
    )
    book.close()
