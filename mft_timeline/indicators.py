"""Heuristic indicators applied to timeline events.

Indicators do not assert malice. Each flag narrows an analyst's review to the
handful of entries that matter, and every flag is explainable in one sentence.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import timedelta

from .parser import ACTION_CREATED, TimelineEvent, timestomp_check

FLAG_TIMESTOMP = "timestomp_suspected"
FLAG_DOUBLE_EXT = "double_extension"
FLAG_ADS = "alternate_data_stream"
FLAG_TEMP_EXEC = "executable_in_temp"
FLAG_USER_WRITABLE = "executable_in_user_writable_path"
FLAG_TINY_EXEC = "small_executable"
FLAG_RECYCLE = "recycle_bin"
FLAG_STAGED = "written_then_deleted"

EXECUTABLE_EXTENSIONS = frozenset(
    {
        "exe", "dll", "scr", "com", "cpl", "sys", "drv",
        "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse",
        "hta", "wsf", "wsh", "msi", "msp", "jar", "py", "sh",
    }
)
ARCHIVE_EXTENSIONS = frozenset({"zip", "rar", "7z", "iso", "img", "cab", "tar", "gz"})
DOCUMENT_EXTENSIONS = frozenset({"pdf", "doc", "docx", "xls", "xlsx", "rtf", "txt", "jpg", "png"})

TEMP_MARKERS = (
    "\\windows\\temp\\",
    "\\appdata\\local\\temp\\",
    "\\temp\\",
    "\\tmp\\",
)
USER_WRITABLE_MARKERS = (
    "\\appdata\\",
    "\\downloads\\",
    "\\desktop\\",
    "\\programdata\\",
    "\\users\\public\\",
    "\\perflogs\\",
    "\\$recycle.bin\\",
)
RECYCLE_MARKERS = ("\\$recycle.bin\\", "\\$extend\\")

TINY_EXECUTABLE_BYTES = 200 * 1024


@dataclass(frozen=True, slots=True)
class FlaggedEvent:
    event: TimelineEvent
    flags: tuple[str, ...]
    score: int

    @property
    def path(self) -> str:
        return self.event.path

    def to_row(self) -> dict[str, object]:
        return {
            "timestamp": self.event.timestamp.isoformat(timespec="seconds"),
            "source": self.event.source,
            "action": self.event.action,
            "path": self.event.path,
            "size": "" if self.event.size is None else self.event.size,
            "score": self.score,
            "flags": ";".join(self.flags),
            "reason": self.event.reason,
        }


def _lower_path(path: str) -> str:
    return path.replace("/", "\\").lower()


def extension_of(name: str) -> str:
    cleaned = name.strip()
    if "." not in cleaned:
        return ""
    return cleaned.rsplit(".", 1)[-1].lower()


def has_double_extension(name: str) -> bool:
    """``invoice.pdf.exe`` - executable disguised as a document."""
    parts = [p.lower() for p in name.split(".") if p]
    if len(parts) < 3:
        return False
    return parts[-1] in EXECUTABLE_EXTENSIONS and parts[-2] in (
        DOCUMENT_EXTENSIONS | ARCHIVE_EXTENSIONS
    )


def has_alternate_data_stream(path: str) -> bool:
    """A ':' after the drive letter means an NTFS alternate data stream."""
    if len(path) > 2 and path[1] == ":":
        return ":" in path[2:]
    return ":" in path


def flag_event(event: TimelineEvent) -> tuple[list[str], int]:
    flags: list[str] = []
    score = 0
    path = _lower_path(event.path)
    name = event.name or path.rsplit("\\", 1)[-1]
    extension = extension_of(name)
    is_executable = extension in EXECUTABLE_EXTENSIONS

    if event.action == ACTION_CREATED and timestomp_check(event):
        flags.append(FLAG_TIMESTOMP)
        score += 40
    if has_double_extension(name):
        flags.append(FLAG_DOUBLE_EXT)
        score += 30
    if has_alternate_data_stream(event.path):
        flags.append(FLAG_ADS)
        score += 25
    if is_executable and any(marker in path for marker in TEMP_MARKERS):
        flags.append(FLAG_TEMP_EXEC)
        score += 25
    elif is_executable and any(marker in path for marker in USER_WRITABLE_MARKERS):
        flags.append(FLAG_USER_WRITABLE)
        score += 15
    if is_executable and event.size is not None and 0 < event.size <= TINY_EXECUTABLE_BYTES:
        flags.append(FLAG_TINY_EXEC)
        score += 10
    if any(marker in path for marker in RECYCLE_MARKERS):
        flags.append(FLAG_RECYCLE)
        score += 5
    return flags, score


def flag_timeline(events: Iterable[TimelineEvent]) -> list[FlaggedEvent]:
    return [
        FlaggedEvent(event, tuple(flags), score)
        for event in events
        for flags, score in [flag_event(event)]
        if flags
    ]


def detect_written_then_deleted(
    events: Sequence[TimelineEvent], window: timedelta = timedelta(hours=1)
) -> list[FlaggedEvent]:
    """Files created and then deleted within a short window.

    Staging behaviour: an archive or loader is written, then removed. Deletion is
    taken from the record state (Flags/InUse column) rather than the path, so both
    recycle-bin and permanent deletions are covered.
    """
    created: dict[str, TimelineEvent] = {}
    deleted: dict[str, TimelineEvent] = {}
    for event in events:
        key = _lower_path(event.path)
        if event.deleted:
            deleted.setdefault(key, event)
        elif event.action == ACTION_CREATED:
            created.setdefault(key, event)

    flagged: list[FlaggedEvent] = []
    for path, create_event in created.items():
        delete_event = deleted.get(path)
        if delete_event is None:
            continue
        if not (timedelta(0) <= delete_event.timestamp - create_event.timestamp <= window):
            continue
        flags = (FLAG_STAGED, FLAG_RECYCLE) if any(
            marker in path for marker in RECYCLE_MARKERS
        ) else (FLAG_STAGED,)
        flagged.append(FlaggedEvent(create_event, flags, 20))
    return flagged


def rank(flagged: Iterable[FlaggedEvent], limit: int | None = None) -> list[FlaggedEvent]:
    ordered = sorted(
        flagged,
        key=lambda f: (-f.score, f.event.timestamp, f.event.path),
    )
    return ordered[:limit] if limit else ordered


def summarise(flagged: Iterable[FlaggedEvent]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in flagged:
        for flag in item.flags:
            counts[flag] = counts.get(flag, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))
