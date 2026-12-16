"""Check the published files against the raw timing rows on both machines."""

from collections import Counter
from statistics import median
import csv
import math
import re
import xml.etree.ElementTree as ET
import openpyxl
import pymupdf
from PIL import Image, ImageStat, ImageChops
from analyze import HOSTS, RAW, OUT, read, combine, load
from art import HASH_COLORS, COLORS, CPU, W, percent, TimeScale
from render import DIAGRAMS
from workbook import checks, crc_checks

EXPECTED = {
    "ML-DSA": 9,
    "ML-KEM": 9,
    "FN-DSA": 6,
    "FAEST": 36,
    "SLH-DSA": 54,
    "WOTS+C": 24,
    "AES": 9,
    "Keccak": 12,
    "BLAKE3": 31,
    "SHA-256": 38,
    "SHA-512": 50,
    "SHA3-256": 42,
    "CRC-32C": 22,
    "Streams": 47,
}
TUNED = {"ML-DSA", "ML-KEM", "FN-DSA", "AES", "Keccak", "BLAKE3", "SHA-256", "SHA-512", "SHA3-256"}


def audit_inputs():
    all_rows = {}
    for tune in ["portable", "native"]:
        for h in HOSTS:
            raw = RAW / h
            if tune == "portable":
                assert ("NativeArmV9" if h == "c8g" else "NativeX86V4C") in (
                    raw / "verify.txt"
                ).read_text()
                assert "Complete outputs match the references." in (raw / "verify.txt").read_text()
                assert "1.100.1" in (raw / "toolchains.txt").read_text()
                assert (
                    "Neoverse-V2" in (raw / "cpu.txt").read_text()
                    if h == "c8g"
                    else "AMD EPYC 9R45" in (raw / "cpu.txt").read_text()
                )
                assert "failures=0" in (raw / "timings.txt").read_text()
            else:
                assert "failures=0" in (raw / "controls.txt").read_text()
                raw = raw / "native"
            a = read(h, tune)
            ctr = Counter(f for f, k in a)
            assert ctr.pop("Keccak-f[1600]") == (3 if h == "c8a" else 4)
            expected = {k: v for k, v in EXPECTED.items() if tune == "portable" or k in TUNED}
            assert dict(ctr) == expected, (h, tune, ctr, expected)
            for (fam, key), series in a.items():
                for m, v in series.items():
                    all_rows[tune, h + ".4xlarge", fam, key, m] = v
            print(h, tune, len(a), "workloads", sum(map(len, a.values())), "timings")
            for sha in ["sha256", "sha512", "sha3"]:
                for suffix in ["single", "parallel"]:
                    cases = load(raw / f"{sha}_{suffix}.json")
                    for r in cases:
                        assert r["count"] == (
                            128
                            if r["name"].startswith("parallel/")
                            else (
                                64
                                if r["name"].startswith(("packed/", "batch/", "prefix/"))
                                else 2
                                if r["name"].startswith("pair/")
                                else 1
                            )
                        )
        if tune == "native":
            continue
        for h in HOSTS:
            bench = checks(h)
            assert len(crc_checks(h)) == 66
            assert len(bench) == 71, (h, len(bench))
            assert all(len(a) == 3 and min(a) > 0 for a in bench.values())
    with open(OUT / "timings.csv") as f:
        rows = list(csv.reader(f))[1:]
        assert len(all_rows) == len(rows)
        for row in rows:
            assert math.isclose(float(row[-1]), all_rows.pop(tuple(row[:-1])), abs_tol=1e-9)
    assert not all_rows


def validate_figures(figs, table=None, book=None):
    raw = combine()
    if table:
        for row in table["rows"]:
            for i, hr in enumerate(row["median_ratios"]):
                for j, ref in enumerate(row["refs"]):
                    ratios = [
                        raw[tuple(k)][i][row["primary"]] / raw[tuple(k)][i][ref]
                        for k in row["workloads"]
                    ]
                    assert math.isclose(median(ratios), hr[j])
        assert len(table["rows"]) == 13
        wots = table["wots"]
        assert wots["hashes"] == ["BLAKE3", "SHA-256", "SHA3-256"] and wots["batch"] == 64
        assert wots["workload"] == "w256/batch_verify_per_sig"
        assert not any(row["name"].startswith("WOTS+") for row in table["rows"])
        overview = ET.parse(OUT / "00-overview.svg")
        labels = [t.get("aria-label") for t in overview.findall(".//*[@aria-label]")]
        absolute = labels[labels.index("WOTS+C  /  W256") :]
        assert not any("%" in text for text in absolute)
        expected = []
        for index, group in enumerate(raw["WOTS+C", wots["workload"]]):
            for key, value in zip(wots["hashes"], wots["microseconds"][index], strict=True):
                assert math.isclose(group[key], value)
                expected.append(f"{value:.3g} µs")
        assert [text for text in absolute if text.endswith(" µs")] == expected
    assert len(set(d["id"] for d in figs)) == len(figs)
    if table:
        assert sum("-x-" in d["id"] for d in figs) == 8
    for d in figs:
        stem = OUT / d["id"]
        svg = ET.parse(stem.with_suffix(".svg"))
        labels = [t.get("aria-label") for t in svg.findall(".//*[@aria-label]")]
        img = Image.open(stem.with_suffix(".png"))
        assert img.size == (2 * W, 2 * int(svg.getroot().get("height")))
        assert img.mode == "RGB"
        assert stem.with_suffix(".png").stat().st_size < 5000000
        if "-x-" in d["id"]:
            assert img.size == (2400, 1350)
            assert len(d["alt"]) <= 1000
        assert d["title"] in labels
        assert all(k in labels for k in d["legend"])
        assert any(d["caption"] in text for text in labels)
        assert any("v2026.12.0" in text for text in labels)
        assert any("80893a698" in text and "preview" in text for text in labels)
        assert all(s in labels for v in d["versions"] if v for s in v.split("|"))
        axis = TimeScale(row["microseconds"] for row in d["rows"])
        assert d["unit"] == axis.unit and d["scale"] == ("log" if axis.log else "linear")
        timings = [t for t in labels if re.fullmatch(r"[0-9,.]+ (ns|µs|ms|s)", t)]
        assert {t.split()[1] for t in timings} == {d["unit"]}
        assert len(timings) == 6 * len(d["rows"])
        if axis.log:
            assert f"Log scale ({axis.unit})" in labels
        colors = COLORS
        if d["rows"][0]["series"][0][0] == "WOTS+C":
            assert d["median_ratios"] is None
            assert "Median time" not in labels and not any(t.endswith("%") for t in labels)
            colors = HASH_COLORS
        marks = svg.findall(".//*[@data-us]")
        assert len(marks) == len(timings)
        indexed = {
            (int(m.get("data-row")), int(m.get("data-cpu")), int(m.get("data-series"))): m
            for m in marks
        }

        # Compare every label, color and position with its original measurement.
        points = []
        for k, row in enumerate(d["rows"]):
            for i in (0, 1):
                for j, (fam, key, method) in enumerate(row["series"]):
                    value = raw[fam, key][i][method]
                    assert math.isclose(value, row["microseconds"][i][j])
                    mark = indexed[k, i, j]
                    assert math.isclose(value, float(mark.get("data-us")), rel_tol=1e-10)
                    text = timings[6 * k + 3 * i + j]
                    assert text == axis.show(value)
                    shown = float(text.split()[0].replace(",", ""))
                    assert math.isclose(
                        shown, value * {"ns": 1000, "µs": 1, "ms": 0.001}[axis.unit], rel_tol=0.005
                    )
                    x, y, w, h = (float(mark.get(f)) for f in ("x", "y", "width", "height"))
                    assert mark.tag.endswith("rect") and x == CPU[i] and w >= 2.5
                    cx, cy, pos = x + w / 2, y + h / 2, w
                    assert mark.get("fill") == colors[j]
                    rgb = img.getpixel((int(2 * cx), int(2 * cy)))
                    assert bytes(rgb).hex() == colors[j][1:], (d["title"], key, rgb)
                    points.append((value, pos))

        # One fit must explain all rows on both CPUs. A row-local rescaling fails this check.
        points.sort()
        assert all(a[1] <= b[1] + 0.00001 for a, b in zip(points, points[1:]))
        lo, start = points[0]
        hi, end = points[-1]
        for value, pos in points:
            if axis.log:
                expected = start + math.log(value / lo) / math.log(hi / lo) * (end - start)
            else:
                expected = end * value / hi
            assert abs(pos - expected) < 0.002, (d["id"], value, pos, expected)
        if d["median_ratios"]:
            for i in [0, 1]:
                for j in [1, 2]:
                    ratio = median(
                        row["microseconds"][i][0] / row["microseconds"][i][j] for row in d["rows"]
                    )
                    assert math.isclose(ratio, d["median_ratios"][i][j - 1])
                    assert percent(100 * (ratio - 1)) in labels
    if book:
        pdf = pymupdf.open(book)
        pages = [table, *figs]
        for d in DIAGRAMS:
            stem = OUT / d.STEM
            svg = ET.parse(stem.with_suffix(".svg"))
            assert svg.getroot().find("{http://www.w3.org/2000/svg}desc").text == d.ALT
            assert Image.open(stem.with_suffix(".png")).size == (2400, 1350)
            assert len(d.ALT) <= 1000
            pages.append(dict(id=d.STEM))
        assert len(pdf) == len(pages)
        for i, d in enumerate(pages):
            page = pdf[i].get_pixmap(matrix=pymupdf.Matrix(4 / 3, 4 / 3), alpha=False)
            im = Image.frombytes("RGB", [page.width, page.height], page.samples)
            ref = (
                Image.open((OUT / d["id"]).with_suffix(".png"))
                .convert("RGB")
                .resize(im.size, Image.Resampling.LANCZOS)
            )
            diff = ImageStat.Stat(ImageChops.difference(im, ref)).mean
            assert max(diff) < 4, (d["id"], diff)
        assert len(pdf.get_toc()) >= len(pdf)
    print(
        len(figs),
        "timing charts,",
        sum(len(d["rows"]) * 6 for d in figs),
        "checked measurements and",
        len(table["rows"]) if table else 0,
        "overview rows",
    )


def workbook():
    f = OUT / "Commonware-benchmarks.xlsx"
    doc = openpyxl.load_workbook(f, read_only=True, data_only=True)
    assert doc.sheetnames == [
        "Comparisons",
        "Timings",
        "Repeat checks",
        "CRC repeats",
        "Stream bytes",
        "Guide",
    ]
    for sh in doc:
        assert sh.max_row > 3
        for a in sh.iter_rows(min_row=4, values_only=True):
            if sh.title == "Comparisons":
                assert math.isclose(a[4] / a[5] - 1, a[6], abs_tol=1e-12)
                assert math.isclose(a[7] / a[8] - 1, a[9], abs_tol=1e-12)
            if sh.title == "Timings":
                for j in (3, 4):
                    if a[j + 2] is not None:
                        assert math.isclose(a[j + 2] / a[j] - 1, a[j + 4], abs_tol=1e-12)
        print(sh.title, sh.max_row - 3)
    doc.close()


def check():
    audit_inputs()
    validate_figures(
        load(OUT / "charts.json"), load(OUT / "overview.json"), OUT / "Commonware-benchmarks.pdf"
    )
    cards = load(OUT / "highlights.json")
    assert len(cards) == 9
    assert sum(len(card["rows"]) for card in cards) == 96
    validate_figures(cards)
    workbook()


if __name__ == "__main__":
    check()
