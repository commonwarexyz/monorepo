"""Parse perf stat's delimited event counts without accepting scaled values."""

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class EventCount:
    value: int | float
    unit: str
    running_pct: float


def read_counts(path: Path, expected: tuple[str, ...]) -> dict[str, EventCount]:
    counts = {}
    for line in path.read_text().splitlines():
        fields = line.split(";")
        if len(fields) < 5:
            continue
        value, unit, event, _, running = (field.strip() for field in fields[:5])
        if event not in expected:
            continue
        if event in counts:
            raise ValueError(f"{path}: duplicate event {event}")
        if value.startswith("<"):
            raise ValueError(f"{path}: {event} {value}")
        running_pct = float(running)
        if running_pct != 100:
            raise ValueError(f"{path}: {event} multiplexed ({running_pct:.2f}%)")
        parsed = float(value) if "." in value else int(value)
        counts[event] = EventCount(parsed, unit, running_pct)
    missing = set(expected) - counts.keys()
    if missing:
        raise ValueError(f"{path}: missing events {sorted(missing)}")
    return counts
