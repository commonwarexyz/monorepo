"""Median release time ratios over the cases named in each row."""

from statistics import median
from art import Art, BLUE, INK, LINE, SUB, TINT, W, PAD, HASH_COLORS, percent
from render import FN, FAEST, SLH, HASHLEG, KEC
from analyze import OUT, CW, ML, HASHES
from versions import labels, BUILD, PREVIEW


def summary(d):
    specs = [
        ("ML-DSA", "ML-DSA", ML, "", 9),
        ("ML-KEM", "ML-KEM", ML, "", 9),
        ("FN-DSA", "FN-DSA", FN, "", 6),
        ("FAEST", "FAEST", FAEST, "", 36),
        ("SLH-DSA", "SLH-DSA", SLH, "", 36),
        ("AES · ECB", "AES", KEC, "ecb", 3),
        ("BLAKE3", "BLAKE3", HASHLEG["BLAKE3"], "hash/", 12),
        ("SHA-256", "SHA-256", ML, "hash/", 12),
        ("SHA-512", "SHA-512", ML, "hash/", 17),
        ("SHA3-256", "SHA3-256", HASHLEG["SHA3-256"], "hash/", 15),
        ("SHA3-512", "Keccak", KEC, "SHA3-512/", 3),
        ("SHAKE", "Keccak", KEC, "SHAKE", 6),
        ("CRC-32C", "CRC-32C", (CW, "crc-fast", "crc32c"), "", 22),
    ]
    results = []
    for name, fam, methods, subset, n in specs:
        keys = [
            (f, k)
            for (f, k), rs in d.items()
            if fam == f and subset in k and set(methods).issubset(rs[0])
        ]
        if len(keys) != n:
            raise AssertionError((fam, len(keys), n))
        m, a, b = methods
        ratios = [
            [median(d[key][i][m] / d[key][i][p] for key in keys) for p in (a, b)] for i in (0, 1)
        ]
        results.append(
            dict(name=name, primary=m, refs=[a, b], workloads=keys, median_ratios=ratios)
        )
    return results


def wots_times(p, data, y):
    """One time per verified signature for each hash and processor."""
    workload = "w256/batch_verify_per_sig"
    cpus = data["WOTS+C", workload]
    p.line(y, INK, 2)
    p.text(43, y + 39, "WOTS+C  /  W256", 23, "s")
    p.text(43, y + 72, "Batch of 64 signatures", 19, "s", SUB)
    p.text(43, y + 102, "Verification time per signature", 19, "r", SUB)
    for x, title, cpu in zip((586, 973), ("c8a · AMD Zen 5", "c8g · Graviton4"), cpus):
        p.text(x, y + 39, title, 21, "s", INK, "center")
        for k, (name, color) in enumerate(zip(HASHES, HASH_COLORS)):
            middle = x + (k - 1) * 124
            p.text(middle, y + 71, name, 18, "s", color, "center")
            p.text(middle, y + 103, f"{cpu[name]:.3g} µs", 21, "b", INK, "center", 117)
    for x in (389, 779):
        p.rect(x, y + 15, 1, 96, LINE)
    p.line(y + 126, INK, 2)
    return dict(
        family="WOTS+C",
        workload=workload,
        batch=64,
        hashes=HASHES,
        microseconds=[[cpu[h] for h in HASHES] for cpu in cpus],
    )


def overview(d):
    rows = summary(d)
    step = 56
    h = 227 + len(rows) * step + 126
    p = Art(h, "Commonware cryptography")
    p.text(108, 54, "Commonware cryptography", 36, "s")
    p.text(109, 80, BUILD + "  ·  " + PREVIEW, 19, "r", SUB)
    p.text(W - PAD, 62, "Median change in elapsed time", 24, "s", SUB, "right")
    p.line(97, INK, 2)
    p.text(43, 135, "Benchmark", 21, "s")
    p.text(296, 135, "References", 21, "s")
    for x, s in [(786, "c8a · AMD Zen 5"), (1038, "c8g · Graviton4")]:
        p.text(x, 135, s, 21, "s", INK, "center")
    p.rect(PAD, 151, W - 2 * PAD, 43, TINT)
    for x, s, align in [
        (43, "Primitive", "left"),
        (246, "Cases", "center"),
        (296, "A", "left"),
        (470, "B", "left"),
        (715, "vs A", "center"),
        (841, "vs B", "center"),
        (972, "vs A", "center"),
        (1098, "vs B", "center"),
    ]:
        p.text(x, 180, s, 19, "s", SUB, align)
    for j, row in enumerate(rows):
        y = 194 + j * step
        if j % 2:
            p.rect(PAD, y, W - PAD * 2, step, "#f6f7fa")
        p.text(43, y + 35, row["name"], 21, "s", INK, maxwidth=166)
        p.text(246, y + 35, str(len(row["workloads"])), 19, "n", SUB, "center")
        _, _, versions = labels(row["workloads"][0][0], row["name"], [row["primary"], *row["refs"]])
        row["reference_versions"] = versions[1:]
        for x, r, detail in zip([296, 470], row["refs"], versions[1:]):
            if detail:
                p.text(x, y + 23, r, 18, "s", INK, maxwidth=158)
                p.text(x, y + 44, detail, 17, "r", SUB, maxwidth=158)
            else:
                p.text(x, y + 35, r, 18, "s", INK, maxwidth=158)
        for x, value in zip((715, 841, 972, 1098), sum(row["median_ratios"], [])):
            delta = 100 * (value - 1)
            p.text(
                x,
                y + 35,
                percent(delta),
                22,
                "b",
                BLUE if delta < -0.05 else SUB,
                "center",
                maxwidth=118,
            )
    for x in (648, 907):
        p.rect(x, 151, 1, h - 310, LINE)
    wots = wots_times(p, d, h - 159)
    p.save(OUT / "00-overview")
    return dict(
        id="00-overview",
        title="Commonware cryptography",
        build=BUILD,
        revision=PREVIEW,
        rows=rows,
        wots=wots,
    )
