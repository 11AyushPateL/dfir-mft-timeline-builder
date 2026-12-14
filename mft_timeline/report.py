"""Report generation: full timeline CSV, flagged CSV, JSON summary, Markdown brief."""

from __future__ import annotations

import csv
import json
from collections.abc import Iterable, Sequence
from datetime import datetime, timezone
from pathlib import Path

from . import indicators
from .parser import ParseStats, TimelineEvent

TIMELINE_COLUMNS = (
    "timestamp",
    "source",
    "action",
    "path",
    "name",
    "size",
    "deleted",
    "flags",
    "reason",
)


def _write_csv(path: Path, rows: Iterable[dict[str, object]], columns: Sequence[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(columns), extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({column: row.get(column, "") for column in columns})


def build_summary(
    events: Sequence[TimelineEvent],
    flagged: Sequence[indicators.FlaggedEvent],
    stats: ParseStats,
    *,
    generated_at: datetime | None = None,
    inputs: Sequence[str] = (),
) -> dict[str, object]:
    generated_at = generated_at or datetime.now(timezone.utc)
    scores = [item.score for item in flagged]
    return {
        "tool": "mft-timeline",
        "generated_at": generated_at.isoformat(timespec="seconds"),
        "inputs": list(inputs),
        "parse": stats.as_dict(),
        "timeline": {
            "events": len(events),
            "first": events[0].timestamp.isoformat(timespec="seconds") if events else None,
            "last": events[-1].timestamp.isoformat(timespec="seconds") if events else None,
            "distinct_paths": len({event.path.lower() for event in events}),
            "deleted_candidates": sum(1 for event in events if event.deleted),
        },
        "flags": {
            "flagged_events": len(flagged),
            "by_flag": indicators.summarise(flagged),
            "max_score": max(scores) if scores else 0,
            "paths_above_25": len({item.path.lower() for item in flagged if item.score >= 25}),
        },
    }


def render_markdown(
    events: Sequence[TimelineEvent],
    flagged: Sequence[indicators.FlaggedEvent],
    summary: dict[str, object],
    *,
    top: int = 20,
) -> str:
    parse = summary["parse"]
    timeline = summary["timeline"]
    flag_summary = summary["flags"]

    lines: list[str] = []
    lines.append("# Filesystem timeline brief")
    lines.append("")
    lines.append(f"- Generated (UTC): `{summary['generated_at']}`")
    lines.append(f"- Input files: {parse['files']}")
    lines.append(
        f"- Records read: {parse['records']} "
        f"({parse['skipped_empty']} produced no timestamp)"
    )
    lines.append(
        f"- Timeline events: {timeline['events']} across {timeline['distinct_paths']} paths"
    )
    if timeline["first"]:
        lines.append(f"- Time range: `{timeline['first']}` to `{timeline['last']}`")
    lines.append(f"- Deleted-record candidates: {timeline['deleted_candidates']}")
    lines.append("")

    lines.append("## Indicator summary")
    lines.append("")
    by_flag = flag_summary["by_flag"]
    if by_flag:
        lines.append("| Indicator | Count |")
        lines.append("| --- | --- |")
        for flag, count in by_flag.items():
            lines.append(f"| `{flag}` | {count} |")
    else:
        lines.append("No indicators fired.")
    lines.append("")

    lines.append(f"## Review list (top {min(top, len(flagged))} of {len(flagged)})")
    lines.append("")
    if flagged:
        lines.append("| Score | Timestamp (UTC) | Action | Path | Indicators |")
        lines.append("| --- | --- | --- | --- | --- |")
        for item in flagged[:top]:
            lines.append(
                f"| {item.score} | {item.event.timestamp.isoformat(timespec='seconds')} "
                f"| {item.event.action} | `{item.event.path}` | {', '.join(item.flags)} |"
            )
    else:
        lines.append("No events scored above zero.")
    lines.append("")

    lines.append("## Indicator reference")
    lines.append("")
    for flag, description in INDICATOR_DESCRIPTIONS.items():
        lines.append(f"- **`{flag}`** - {description}")
    lines.append("")

    lines.append("## Limitations")
    lines.append("")
    lines.append(
        "- Timestamps are taken from the $STANDARD_INFORMATION (0x10) attributes. "
        "Corroborate key events against $FILE_NAME (0x30) and USN before drawing conclusions."
    )
    lines.append(
        "- Access times are excluded by default (`--include-accessed` to enable). They are "
        "disabled or lazy-updated on most Windows systems and generate enormous noise."
    )
    lines.append(
        "- 'Deleted' is derived from a Flags/InUse column when the export provides one. "
        "Without it, only `$Recycle.Bin` paths are treated as deleted."
    )
    lines.append(
        "- Indicators are review triggers, not findings. Legitimate software writes to Temp "
        "and Downloads constantly."
    )
    lines.append("")
    return "\n".join(lines)


INDICATOR_DESCRIPTIONS = {
    indicators.FLAG_TIMESTOMP: (
        "$SI creation time predates $FN creation time, which requires the metadata to have "
        "been rewritten."
    ),
    indicators.FLAG_DOUBLE_EXT: "Executable carrying a document extension, e.g. `invoice.pdf.exe`.",
    indicators.FLAG_ADS: "NTFS alternate data stream present in the path.",
    indicators.FLAG_TEMP_EXEC: "Executable written to a temporary directory.",
    indicators.FLAG_USER_WRITABLE: "Executable in a path a standard user can write to.",
    indicators.FLAG_TINY_EXEC: "Executable smaller than 200 KB, typical of loaders and stagers.",
    indicators.FLAG_RECYCLE: "Path inside $Recycle.Bin or $Extend.",
    indicators.FLAG_STAGED: "File created and recycled within one hour, consistent with staging.",
}


def write_outputs(
    events: Sequence[TimelineEvent],
    flagged: Sequence[indicators.FlaggedEvent],
    output_dir: str | Path,
    *,
    stats: ParseStats,
    inputs: Sequence[str] = (),
    top: int = 20,
    generated_at: datetime | None = None,
) -> dict[str, Path]:
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}

    flag_by_key = {
        (item.event.timestamp, item.event.source, item.event.action, item.event.path): item
        for item in flagged
    }

    def rows() -> Iterable[dict[str, object]]:
        for event in events:
            item = flag_by_key.get((event.timestamp, event.source, event.action, event.path))
            yield {
                "timestamp": event.timestamp.isoformat(timespec="seconds"),
                "source": event.source,
                "action": event.action,
                "path": event.path,
                "name": event.name,
                "size": "" if event.size is None else event.size,
                "deleted": event.deleted,
                "flags": ";".join(item.flags) if item else "",
                "reason": event.reason,
            }

    timeline_csv = output_path / "timeline.csv"
    _write_csv(timeline_csv, rows(), TIMELINE_COLUMNS)
    written["timeline_csv"] = timeline_csv

    flagged_csv = output_path / "flagged.csv"
    _write_csv(
        flagged_csv,
        (item.to_row() for item in flagged),
        ("timestamp", "source", "action", "path", "size", "score", "flags", "reason"),
    )
    written["flagged_csv"] = flagged_csv

    summary = build_summary(events, flagged, stats, generated_at=generated_at, inputs=inputs)
    summary_json = output_path / "summary.json"
    summary_json.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    written["summary_json"] = summary_json

    report_md = output_path / "report.md"
    report_md.write_text(render_markdown(events, flagged, summary, top=top), encoding="utf-8")
    written["report_md"] = report_md

    return written
