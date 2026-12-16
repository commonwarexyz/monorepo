"""Build and check the report from a pair of completed benchmark runs."""

from analyze import OUT, export
import book
import render
import verify
import workbook


def main():
    if not __debug__:
        raise SystemExit("Run Python without -O to enable the result checks.")

    # Normalize each host before pairing workloads across machines.
    export()
    workbook.write(OUT / "Commonware-benchmarks.xlsx")

    # Use the same SVG sources for the individual charts and the PDF.
    figures = render.draw()
    book.write(figures)
    verify.check()
    print("Verified report in", OUT)


if __name__ == "__main__":
    main()
