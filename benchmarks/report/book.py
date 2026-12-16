"""Combine the SVG charts in a bookmarked vector PDF."""

from io import BytesIO
import cairosvg
from pypdf import PdfReader, PdfWriter
from analyze import OUT
from render import DIAGRAMS

NAMES = {
    "01-x-pq": "Post-quantum cryptography",
    "02-x-hashes": "Hash batches",
    "03-families": "Full comparisons",
    "04-profiles": "Parameter sets and workloads",
    "05-consensus": "Consensus",
    "06-stream": "Streams",
}


def book(figures, dest):
    writer = PdfWriter()
    writer.add_metadata(
        {
            "/Title": "Commonware cryptography on c8a and c8g",
            "/Subject": "commonware@v2026.12.0 preview · 80893a698 · 16 December 2026",
            "/Author": "Commonware benchmarks",
        }
    )
    marks = {}
    for i, d in enumerate(figures):
        stem = OUT / d["id"]
        source = stem.with_suffix(".svg")
        data = cairosvg.svg2pdf(bytestring=source.read_bytes())
        page = PdfReader(BytesIO(data)).pages[0]
        writer.add_page(page)
        group = d["id"].split("/")[0]
        if group == "00-overview":
            writer.add_outline_item("Overview", i)
            continue
        if group not in marks:
            marks[group] = writer.add_outline_item(NAMES[group], i)
        title = d["title"]
        if group == "04-profiles" and title.startswith("SLH-DSA"):
            title += (
                " ("
                + ("SHA-2" if "sha2-" in d["id"] else "SHAKE" if "shake-" in d["id"] else "by hash")
                + ")"
            )
        if "wots-c-batch" in d["id"]:
            title += " (batch of 64)"
        if "streams-packed" in d["id"]:
            title += " (16 messages)"
        writer.add_outline_item(title, i, parent=marks[group])
    writer.page_mode = "/UseOutlines"
    writer.write(dest)


def write(figs):
    pages = [dict(id="00-overview"), *figs]
    pages.extend(dict(id=d.STEM, title=d.TITLE) for d in DIAGRAMS)
    book(pages, OUT / "Commonware-benchmarks.pdf")
