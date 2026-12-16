"""Draw the X cards and per-family charts from the normalized release measurements."""

import consensus_card
import epochs
import light_client
import stream_card
import json, statistics
from analyze import OUT, CW, SIZES, ML, SIG, KEM, HASHES, WOTS, combine, size
from art import card, TimeScale, percent
from versions import BUILD, PREVIEW, labels as chart_labels

DIAGRAMS = (consensus_card, light_client, epochs, stream_card)
NAMES = {
    "sign": "Sign",
    "verify": "Verify",
    "keygen": "Keygen",
    "encaps": "Encapsulate",
    "decaps": "Decapsulate",
    "batch_verify_per_sig": "Verify / sig. (batch of 64)",
}
WPROFILE = {
    "w16": "W16",
    "w256": "W256",
    "w512": "W512",
    "w256_balanced": "W256 balanced",
    "w256_192": "W256 · 24 B",
    "w256_256": "W256 · 32 B",
}
FN = (CW, "PQClean Falcon", "fn-dsa")
FAEST = (CW, "faest-arch-opt", "faest-ref")
SLH = (CW, "PQClean SPHINCS+", "RustCrypto")
KEC = (CW, "OpenSSL", "RustCrypto")
HASHLEG = {
    "BLAKE3": (CW, "blake3", "Servil"),
    "SHA-256": ML,
    "SHA-512": ML,
    "SHA3-256": (CW, "RustCrypto", "tiny-keccak"),
}
STREAM = ("W16", "W256", "W256 balanced")
PARTS = [
    ("bmt_leaf_36", "BMT leaf", "36 B"),
    ("mmr_leaf_40", "MMR leaf", "40 B"),
    ("bmt_node_64", "BMT node", "64 B"),
    ("mmr_node_72", "MMR node", "72 B"),
    ("unordered_73", "Unordered", "73 B"),
    ("ordered_105", "Ordered", "105 B"),
]
FAMILIES = ["BLAKE3", "SHA-256", "SHA-512", "SHA3-256"]


def cards(dataset):
    report = []

    def put(file, title, family, legend, items, measure="Time / operation", band=True, short=None):
        if family == "WOTS+C":
            band = False
        rows = []
        source = []
        for entry in items:
            key, label, detail = entry[:3]
            methods = entry[3] if len(entry) > 3 else legend
            refs = [
                (family, k, m) for k, m in zip(key if isinstance(key, list) else [key] * 3, methods)
            ]
            if any((f, k) not in dataset or m not in dataset[f, k][0] for f, k, m in refs):
                raise KeyError((title, refs))
            times = [[dataset[f, k][i][m] for f, k, m in refs] for i in range(2)]
            source.append(dict(label=label, detail=detail, series=refs, microseconds=times))
            rows.append((label, detail, times))
        ratios = (
            [
                [statistics.median(v[i][0] / v[i][j] for _, _, v in rows) for j in (1, 2)]
                for i in (0, 1)
            ]
            if band
            else None
        )
        caption, names, versions = chart_labels(family, title, legend)
        axis = TimeScale(row["microseconds"] for row in source)
        report.append(
            dict(
                id=file,
                title=title,
                measure=measure,
                unit=axis.unit,
                scale="log" if axis.log else "linear",
                caption=caption,
                legend=names,
                versions=versions,
                rows=source,
                median_ratios=ratios,
            )
        )
        card(OUT / file, title, names, rows, measure, caption, versions, short=short, band=band)

    def matrix(pref, labels, ops):
        return [(f"{pref}{key}/{op}", label, NAMES[op]) for key, label in labels for op in ops]

    for n, fam, stem, params, ops, op, title in [
        (1, "ML-DSA", "ml_dsa_", [44, 65, 87], SIG, "sign", "Time / signature"),
        (2, "ML-KEM", "ml_kem_", [512, 768, 1024], KEM, "decaps", "Time / operation"),
    ]:
        name = fam.lower()
        labels = [(str(p), f"{fam}-{p}") for p in params]
        put(
            f"01-x-pq/{n:02}-{name}-{op}",
            fam + "  /  " + NAMES[op],
            fam,
            ML,
            [(stem + str(p) + "/" + op, label, "") for p, label in labels],
            title,
        )
        items = matrix(stem, labels, ops)
        put(f"03-families/{n:02}-{name}", fam, fam, ML, items)
        put(f"highlights/{3 - n:02}-{name}", fam, fam, ML, items)
    put(
        "01-x-pq/03-slh-dsa-sign",
        "SLH-DSA  /  Sign",
        "SLH-DSA",
        SLH,
        [(f"sha2_{p}f/sign", f"SHA2-{p}f", "") for p in [128, 192, 256]],
        "Time / signature",
        short=("PQClean", "RustCrypto"),
    )
    put(
        "01-x-pq/04-wots-c-verify",
        "WOTS+C  /  Verify",
        "WOTS+C",
        HASHES,
        [
            (v + "/batch_verify_per_sig", WPROFILE[v], "Batch of 64")
            for v in ("w16", "w256", "w512")
        ],
        "Time / signature",
    )
    for folder in ("03-families", "highlights"):
        put(
            f"{folder}/03-fn-dsa",
            "FN-DSA",
            "FN-DSA",
            ("Commonware (integer)", *FN[1:]),
            [
                (*r, FN)
                for r in matrix("falcon_", [("512", "FN-DSA-512"), ("1024", "FN-DSA-1024")], SIG)
            ],
            short=("PQClean", "fn-dsa"),
        )
    for op in SIG:
        put(
            "04-profiles/faest-" + op,
            "FAEST  /  " + NAMES[op],
            "FAEST",
            FAEST,
            [(f"faest_{p}/{op}", p, "") for p in SIZES],
        )
        put(
            "04-profiles/faest-em-" + op,
            "FAEST-EM  /  " + NAMES[op],
            "FAEST",
            FAEST,
            [(f"faest_em_{p}/{op}", p, "") for p in SIZES],
        )
        for sub in ["sha2", "shake"]:
            put(
                f"04-profiles/slh-dsa-{sub}-" + op,
                "SLH-DSA  /  " + NAMES[op],
                "SLH-DSA",
                SLH,
                [(f"{sub}_{p}/{op}", sub.upper() + "-" + p, "") for p in SIZES],
                short=("PQClean", "RustCrypto"),
            )
        put(
            "04-profiles/slh-dsa-suites-" + op,
            "SLH-DSA  /  " + NAMES[op],
            "SLH-DSA",
            ("BLAKE3", "SHA-2", "SHAKE"),
            [
                ([f"{sub}_{p}/{op}" for sub in ("blake3", "sha2", "shake")], p, "", [CW] * 3)
                for p in SIZES
            ],
        )
    # The highlights put every key operation for a family on one card.
    for folder, faest, slh, ops, wots_ops in (
        ("03-families", "04", "05", ("sign", "verify"), SIG),
        ("highlights", "05", "04", SIG, (*SIG, "batch_verify_per_sig")),
    ):
        put(
            f"{folder}/{faest}-faest",
            "FAEST  /  128-bit sets",
            "FAEST",
            FAEST,
            matrix(
                "faest_",
                [
                    ("128f", "128f"),
                    ("128s", "128s"),
                    ("em_128f", "EM-128f"),
                    ("em_128s", "EM-128s"),
                ],
                ops,
            ),
        )
        put(
            f"{folder}/{slh}-slh-dsa",
            "SLH-DSA  /  128-bit sets",
            "SLH-DSA",
            SLH,
            matrix(
                "",
                [
                    (p, p.replace("_", "-").replace("sha2", "SHA2").replace("shake", "SHAKE"))
                    for p in ["sha2_128f", "sha2_128s", "shake_128f", "shake_128s"]
                ],
                ops,
            ),
            short=("PQClean", "RustCrypto"),
        )
        put(
            f"{folder}/06-wots-c",
            "WOTS+C",
            "WOTS+C",
            HASHES,
            matrix("", [(k, WPROFILE[k]) for k in ["w16", "w256", "w512"]], wots_ops),
        )
    for op in (*SIG, "batch_verify_per_sig"):
        batch = op == "batch_verify_per_sig"
        put(
            "04-profiles/wots-c-" + ("batch" if batch else op),
            "WOTS+C  /  " + ("Verify" if batch else NAMES[op]),
            "WOTS+C",
            HASHES,
            [(f"{k}/{op}", WPROFILE[k], "Batch of 64" if batch else "") for k in WOTS],
            "Time / signature" if batch else "Time / operation",
        )
    for i, fam in enumerate(FAMILIES):
        slug = fam.lower()
        leg = HASHLEG[fam]
        singles = [
            ("hash/" + str(n), size(n), "") for n in [32, 64, 4096, 65536, 1048576, 16777216]
        ]
        put(
            f"03-families/{i + 7:02}-{slug}",
            fam + "  /  Hash",
            fam,
            leg,
            singles,
            "Time / message",
        )
        put(
            "04-profiles/" + slug + "-parts",
            fam + "  /  QMDB",
            fam,
            leg,
            [("parts/" + k, label, len_) for k, label, len_ in PARTS],
            "Time / hash",
        )
        if fam == "BLAKE3":
            batches = [
                ("batch/32", "64 × 32 B", "Packed"),
                ("packed/64", "64 × 64 B", "Packed"),
                (
                    "batch/256",
                    "64 × 256 B",
                    "Servil prepacked",
                    (CW, "blake3", "Servil / prepared"),
                ),
            ]
        else:
            batches = [
                ("packed/32", "64 × 32 B", "Packed"),
                ("packed/64", "64 × 64 B", "Packed"),
                ("batch/256", "64 × 256 B", "Separate buffers"),
            ]
        put(
            f"02-x-hashes/{i + 1:02}-{slug}-batch",
            fam + "  /  Batch",
            fam,
            leg,
            batches,
            "Time / batch",
        )
        if fam in ("BLAKE3", "SHA-256"):
            cases = [(k, label, "Single message") for k, label, _ in singles]
            for (k, label, _), shape in zip(
                (PARTS[0], PARTS[3], PARTS[5]),
                ("4 + 32 B", "8 + 32 + 32 B", "8 + 97 B"),
            ):
                cases.append(("parts/" + k, shape, "QMDB · " + label))
            for k, label, detail, *methods in batches:
                if detail == "Packed":
                    detail = "Packed batch"
                cases.append((k, label, detail, *methods))
            number = "07" if fam == "BLAKE3" else "09"
            put(f"highlights/{number}-{slug}", fam, fam, leg, cases)

    # The permutation driver compares both digests and both XOFs with OpenSSL.
    keccak = []
    for algorithm in ("SHA3-256", "SHA3-512", "SHAKE128", "SHAKE256"):
        for family, key in dataset:
            if family == "Keccak" and key.startswith(algorithm + "/"):
                _, n, m = key.split("/")
                keccak.append((key, algorithm, size(int(n)) + " → " + size(int(m))))
    put(
        "highlights/08-keccak",
        "Keccak  /  SHA-3 and SHAKE",
        "Keccak",
        KEC,
        keccak,
        "Input → output",
    )
    put(
        "04-profiles/blake3-parallel",
        "BLAKE3  /  Up to 8 workers",
        "BLAKE3",
        ("Commonware + Strategy", "blake3 + Rayon", "Servil blocks"),
        [
            ("across/" + str(n), size(n), "", (CW, "blake3 / Rayon", "Servil / blocks"))
            for n in (131072, 262144, 1048576, 16777216)
        ],
        "Time / message",
    )
    put(
        "03-families/11-shake",
        "SHAKE",
        "Keccak",
        KEC,
        [
            (f"SHAKE{b}/{n}/{m}", f"SHAKE{b}", size(n) + " → " + size(m))
            for b in [128, 256]
            for n, m in [(32, 32), (32, 1024), (4096, 32)]
        ],
        "Input → output",
    )
    put(
        "03-families/12-sha3-512",
        "SHA3-512  /  Hash",
        "Keccak",
        KEC,
        [(f"SHA3-512/{n}/64", size(n), "") for n in [32, 72, 4096]],
        "Time / message",
    )
    put(
        "03-families/13-aes",
        "AES  /  4,096 blocks",
        "AES",
        KEC,
        [(f"{k}/ecb_64kb", f"AES-{k}", "") for k in [128, 192, 256]],
        "Time / 64 KiB",
    )
    put(
        "03-families/14-crc32c",
        "CRC-32C",
        "CRC-32C",
        (CW, "crc-fast", "crc32c"),
        [(f"checksum/{n}", size(n), "") for n in (32, 64, 256, 4096, 65536, 1048576)],
        "Time / checksum",
    )
    put(
        "03-families/15-streams",
        "WOTS+C  /  Streams",
        "Streams",
        STREAM,
        [("handshake", "Handshake", "Both peers")]
        + [(f"message/{n}/1", size(n), "Send + receive") for n in (64, 256, 1024, 16384, 65536)],
        "Time / operation",
        band=False,
    )
    put(
        "04-profiles/streams-packed",
        "WOTS+C  /  Streams",
        "Streams",
        STREAM,
        [(f"message/{n}/16", size(n), "16 messages") for n in (64, 256, 1024, 16384, 65536)],
        "Time / message",
        band=False,
    )
    put(
        "04-profiles/streams-fanout",
        "WOTS+C  /  Fanout",
        "Streams",
        STREAM,
        [
            (f"fanout/4096/{p}", str(p) + (" peer" if p == 1 else " peers"), "4 KiB each")
            for p in [1, 10, 50, 100]
        ],
        "Sender time",
        band=False,
    )
    return sorted(report, key=lambda x: x["id"])


def describe(d):
    axis = TimeScale(row["microseconds"] for row in d["rows"])
    text = (
        d["title"].replace("  /  ", " / ")
        + ". "
        + d["measure"].replace(" / ", " per ")
        + ". Lower is faster. "
    )
    text += "Shared logarithmic time axis. " if axis.log else "Shared linear time axis. "
    if d["versions"][0]:
        text += d["caption"] + ". "
        text += ", ".join(f"{m} ({v})" for m, v in zip(d["legend"], d["versions"]))
    else:
        text += d["caption"] + "@" + BUILD.split("@")[1] + " " + PREVIEW + ". "
        text += ", ".join(d["legend"])
    text += ", in that order. "
    for i, h in enumerate(["AMD Zen 5 on c8a.4xlarge", "Graviton4 on c8g.4xlarge"]):
        text += h + ". "
        if d["median_ratios"]:
            text += (
                "Median time changes for "
                + ("Commonware" if d["legend"][0] == BUILD else d["legend"][0])
                + " versus the other two series were "
                + " and ".join(percent(100 * (x - 1)) for x in d["median_ratios"][i])
                + ". "
            )
        for row in d["rows"]:
            text += (
                row["label"]
                + (" (" + row["detail"] + ")" if row["detail"] else "")
                + " took "
                + ", ".join(axis.show(v) for v in row["microseconds"][i])
                + ". "
            )
    return text.strip()


def write_alt_text(figs):
    descriptions = [(d["id"], d["alt"]) for d in figs]
    descriptions.extend((d.STEM, d.ALT) for d in DIAGRAMS)
    (OUT / "alt-text.txt").write_text(
        "\n\n".join(name + "\n" + alt for name, alt in descriptions) + "\n"
    )


def draw():
    from overview import overview

    data = combine()
    figures = cards(data)
    for d in figures:
        d["alt"] = describe(d)

    # The PDF indexes the complete series separately from the nine highlights.
    report = [d for d in figures if not d["id"].startswith("highlights/")]
    highlights = [d for d in figures if d["id"].startswith("highlights/")]
    for stem, items in (
        ("charts", report),
        ("highlights", highlights),
        ("overview", overview(data)),
    ):
        (OUT / (stem + ".json")).write_text(json.dumps(items, indent=2, ensure_ascii=False) + "\n")

    for diagram in DIAGRAMS:
        diagram.draw()
    # Use protocol-neutral headings for the standalone consensus diagrams.
    stream_card.draw("wots-c/01-wots-c-stream")
    consensus_card.draw("wots-c/02-wots-c-consensus", "Consensus")
    light_client.draw("wots-c/03-wots-c-light-clients", "Consensus")
    epochs.draw("wots-c/04-wots-c-epoch-handoff")
    write_alt_text(figures)
    return report
