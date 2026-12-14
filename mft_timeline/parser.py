"""Parse forensic timestamp exports into a unified event stream.

Supported inputs, all as CSV:

* ``MFT``  - $MFT output (MFTECmd or equivalent) with $SI/$FN timestamp columns
* ``USN``  - USN journal output with a timestamp and update reason
* ``LNK``  - shortcut metadata with a target path and last-modified time

The parser is deliberately tolerant about column names but strict about
timestamps: a value that cannot be parsed is counted and dropped, never guessed.
"""

from __future__ import annotations

import csv
import re
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

SOURCE_MFT = "mft"
SOURCE_USN = "usn"
SOURCE_LNK = "lnk"

ACTION_CREATED = "created"
ACTION_MODIFIED = "modified"
ACTION_ACCESSED = "accessed"
ACTION_RECORD_CHANGED = "record_changed"
ACTION_USN = "usn_record"
ACTION_LNK_TARGET = "lnk_target"

_LONG_FRACTION_RE = re.compile(r"(\.\d{6})\d+")

_FALLBACK_TIME_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y/%m/%d %H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
)


class ParseError(ValueError):
    """Raised when a timestamp or required field cannot be interpreted."""


def normalise_key(key: object) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(key).strip().lower()).strip("_")


def parse_timestamp(raw: object) -> datetime:
    if isinstance(raw, datetime):
        parsed = raw
    else:
        text = str(raw).strip()
        if not text:
            raise ParseError("empty timestamp")
        # MFTECmd and similar tools emit "YYYY-MM-DD HH:MM:SS.fffffff".
        if "T" not in text and " " in text:
            text = text.replace(" ", "T", 1)
        text = _LONG_FRACTION_RE.sub(r"\1", text)
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            for fmt in _FALLBACK_TIME_FORMATS:
                try:
                    parsed = datetime.strptime(text, fmt)
                    break
                except ValueError:
                    continue
            else:
                raise ParseError(f"unrecognised timestamp: {raw!r}") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class TimelineEvent:
    """One forensic event: a timestamp, where it came from, and what it was."""

    timestamp: datetime
    source: str
    action: str
    path: str
    name: str = ""
    size: int | None = None
    deleted: bool = False
    si_created: datetime | None = None
    fn_created: datetime | None = None
    reason: str = ""

    def sort_key(self) -> tuple[datetime, str, str]:
        return (self.timestamp, self.source, self.path)


@dataclass(slots=True)
class ParseStats:
    files: int = 0
    records: int = 0
    events: int = 0
    skipped_invalid: int = 0
    skipped_empty: int = 0
    by_source: Counter = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.by_source is None:
            self.by_source = Counter()

    def as_dict(self) -> dict[str, object]:
        return {
            "files": self.files,
            "records": self.records,
            "events": self.events,
            "skipped_invalid": self.skipped_invalid,
            "skipped_empty": self.skipped_empty,
            "by_source": dict(self.by_source),
        }


def _rows(path: Path) -> Iterator[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        sample = handle.read(4096)
        handle.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel
        for row in csv.DictReader(handle, dialect=dialect):
            yield {normalise_key(k): (v or "").strip() for k, v in row.items() if k}


def _pick(row: Mapping[str, str], *names: str) -> str:
    for name in names:
        value = row.get(name)
        if value:
            return value
    return ""


def _coerce_int(value: str) -> int | None:
    text = value.strip()
    if not text:
        return None
    try:
        return int(text)
    except ValueError:
        try:
            return int(float(text))
        except ValueError:
            return None


def _split_path(full_path: str) -> tuple[str, str]:
    cleaned = full_path.replace("/", "\\").strip()
    if not cleaned:
        return "", ""
    parts = cleaned.rsplit("\\", 1)
    if len(parts) == 2:
        return parts[0], parts[1]
    return "", cleaned


def _is_deleted(row: Mapping[str, str]) -> bool:
    flags = _pick(row, "flags", "in_use", "file_attributes").lower()
    if "notinuse" in flags.replace(" ", "") or "deleted" in flags:
        return True
    return False


def _mft_times(row: Mapping[str, str]) -> list[tuple[str, str]]:
    """Return (action, timestamp) pairs for an MFT row.

    $SI (0x10) and $FN (0x30) variants are both accepted. Only 0x10 is used for
    the event timestamp because it is what most tools report; the $FN value is
    kept on the event for timestomp comparison.
    """
    pairs: list[tuple[str, str]] = []
    mappings = (
        (ACTION_CREATED, ("created0x10", "created_si", "created", "creation_time")),
        (ACTION_MODIFIED, ("lastmodified0x10", "modified0x10", "modified", "last_modified")),
        (ACTION_ACCESSED, ("lastaccess0x10", "accessed0x10", "accessed", "last_access")),
        (
            ACTION_RECORD_CHANGED,
            ("recordchange0x10", "changed0x10", "record_changed", "entry_modified"),
        ),
    )
    for action, names in mappings:
        raw = _pick(row, *names)
        if raw:
            pairs.append((action, raw))
    return pairs


def parse_mft_row(row: Mapping[str, str], *, include_accessed: bool) -> list[TimelineEvent]:
    parent_path = _pick(row, "parentpath", "parent_path", "directory")
    file_name = _pick(row, "filename", "file_name", "name")
    full_path = _pick(row, "fullpath", "full_path", "path", "target_path")

    if full_path and not file_name:
        parent_path, file_name = _split_path(full_path)
    elif file_name and not full_path:
        full_path = f"{parent_path}\\{file_name}" if parent_path else file_name

    if not full_path:
        return []

    size = _coerce_int(_pick(row, "filesize", "file_size", "size"))
    deleted = _is_deleted(row)

    si_created_raw = _pick(row, "created0x10", "created_si", "created", "creation_time")
    fn_created_raw = _pick(row, "created0x30", "created_fn")
    si_created = fn_created = None
    if si_created_raw:
        try:
            si_created = parse_timestamp(si_created_raw)
        except ParseError:
            si_created = None
    if fn_created_raw:
        try:
            fn_created = parse_timestamp(fn_created_raw)
        except ParseError:
            fn_created = None

    events: list[TimelineEvent] = []
    for action, raw in _mft_times(row):
        if action == ACTION_ACCESSED and not include_accessed:
            continue
        try:
            timestamp = parse_timestamp(raw)
        except ParseError:
            continue
        events.append(
            TimelineEvent(
                timestamp=timestamp,
                source=SOURCE_MFT,
                action=action,
                path=full_path,
                name=file_name,
                size=size,
                deleted=deleted,
                si_created=si_created,
                fn_created=fn_created,
            )
        )
    return events


def parse_usn_row(row: Mapping[str, str]) -> list[TimelineEvent]:
    raw_time = _pick(row, "timestamp", "time", "date")
    if not raw_time:
        return []
    full_path = _pick(row, "fullpath", "full_path", "path", "name")
    if not full_path:
        return []
    reason = _pick(row, "updatereasons", "update_reasons", "reason", "reasons")
    _, file_name = _split_path(full_path)
    try:
        timestamp = parse_timestamp(raw_time)
    except ParseError:
        return []
    return [
        TimelineEvent(
            timestamp=timestamp,
            source=SOURCE_USN,
            action=ACTION_USN,
            path=full_path,
            name=file_name,
            reason=reason,
        )
    ]


def parse_lnk_row(row: Mapping[str, str]) -> list[TimelineEvent]:
    raw_time = _pick(row, "lastmodified", "last_modified", "timestamp", "targetmodified")
    if not raw_time:
        return []
    target = _pick(row, "targetpath", "target_path", "localpath", "local_path", "target")
    if not target:
        return []
    source_file = _pick(row, "sourcefile", "source_file", "name", "shortcut")
    _, target_name = _split_path(target)
    try:
        timestamp = parse_timestamp(raw_time)
    except ParseError:
        return []
    return [
        TimelineEvent(
            timestamp=timestamp,
            source=SOURCE_LNK,
            action=ACTION_LNK_TARGET,
            path=target,
            name=target_name,
            reason=source_file,
        )
    ]


_HANDLERS = {
    SOURCE_MFT: lambda row: None,  # handled directly, needs options
    SOURCE_USN: parse_usn_row,
    SOURCE_LNK: parse_lnk_row,
}


def _sniff_source(path: Path, rows: Sequence[Mapping[str, str]]) -> str:
    suffix = path.suffix.lower()
    if suffix == ".lnk":
        return SOURCE_LNK
    if "usn" in path.name.lower():
        return SOURCE_USN
    header = set(rows[0].keys()) if rows else set()
    if header & {"created0x10", "lastmodified0x10", "parentpath", "entrynumber"}:
        return SOURCE_MFT
    if header & {"updatereasons", "update_reasons", "usn"}:
        return SOURCE_USN
    if header & {"targetpath", "localpath", "sourcefile"}:
        return SOURCE_LNK
    return SOURCE_MFT


def load_timeline(
    inputs: Sequence[str | Path], *, include_accessed: bool = False
) -> tuple[list[TimelineEvent], ParseStats]:
    """Load every input into one de-duplicated, chronologically sorted timeline."""
    stats = ParseStats()
    seen: set[tuple] = set()
    events: list[TimelineEvent] = []

    paths: list[Path] = []
    for raw in inputs:
        path = Path(raw)
        if path.is_dir():
            paths.extend(sorted(p for p in path.iterdir() if p.suffix.lower() in {".csv", ".txt"}))
        elif path.is_file():
            paths.append(path)
        else:
            raise FileNotFoundError(f"input not found: {path}")
    if not paths:
        raise FileNotFoundError("no CSV inputs found")

    for path in paths:
        stats.files += 1
        rows = list(_rows(path))
        stats.records += len(rows)
        source = _sniff_source(path, rows)

        for row in rows:
            try:
                if source == SOURCE_MFT:
                    row_events = parse_mft_row(row, include_accessed=include_accessed)
                else:
                    row_events = _HANDLERS[source](row)
            except ParseError:
                stats.skipped_invalid += 1
                continue
            if not row_events:
                stats.skipped_empty += 1
                continue
            for event in row_events:
                key = (event.timestamp, event.source, event.action, event.path)
                if key in seen:
                    continue
                seen.add(key)
                events.append(event)
                stats.events += 1
                stats.by_source[event.source] += 1

    events.sort(key=lambda e: e.sort_key())
    return events, stats


def coalesce_by_path(events: Iterable[TimelineEvent]) -> dict[str, list[TimelineEvent]]:
    grouped: dict[str, list[TimelineEvent]] = {}
    for event in events:
        grouped.setdefault(event.path.lower(), []).append(event)
    return grouped


def timestomp_check(event: TimelineEvent, tolerance: timedelta = timedelta(seconds=1)) -> bool:
    """$SI created earlier than $FN created indicates manipulated timestamps.

    The $FILE_NAME attribute timestamps are not normally settable from user mode,
    so a file whose $STANDARD_INFORMATION creation time precedes its $FILE_NAME
    creation time has had its metadata rewritten - the classic timestomp.
    """
    if event.si_created is None or event.fn_created is None:
        return False
    return event.si_created + tolerance < event.fn_created
