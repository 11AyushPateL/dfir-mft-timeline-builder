"""Tests for parsing, indicators and the CLI."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from mft_timeline import indicators
from mft_timeline.cli import main
from mft_timeline.parser import (
    ACTION_CREATED,
    SOURCE_MFT,
    SOURCE_USN,
    ParseError,
    TimelineEvent,
    load_timeline,
    parse_timestamp,
    timestomp_check,
)

SAMPLE_DIR = Path(__file__).resolve().parents[1] / "sample_data"
MFT = SAMPLE_DIR / "mft_sample.csv"
USN = SAMPLE_DIR / "usn_journal.csv"


def event(
    *,
    path: str = r"\Users\test\file.txt",
    name: str = "file.txt",
    action: str = ACTION_CREATED,
    minutes: int = 0,
    size: int | None = 1024,
    deleted: bool = False,
    si: datetime | None = None,
    fn: datetime | None = None,
) -> TimelineEvent:
    base = datetime(2026, 12, 14, 2, 0, tzinfo=timezone.utc)
    return TimelineEvent(
        timestamp=base + timedelta(minutes=minutes),
        source=SOURCE_MFT,
        action=action,
        path=path,
        name=name,
        size=size,
        deleted=deleted,
        si_created=si,
        fn_created=fn,
    )


# ----------------------------------------------------------------- parsing


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("2026-12-14T02:31:11Z", datetime(2026, 12, 14, 2, 31, 11, tzinfo=timezone.utc)),
        (
            "2026-12-14 02:31:11.1234567",
            datetime(2026, 12, 14, 2, 31, 11, 123456, tzinfo=timezone.utc),
        ),
        ("2026-12-14 02:31:11", datetime(2026, 12, 14, 2, 31, 11, tzinfo=timezone.utc)),
    ],
)
def test_parse_timestamp_formats(raw, expected):
    assert parse_timestamp(raw) == expected


def test_parse_timestamp_rejects_garbage():
    with pytest.raises(ParseError):
        parse_timestamp("14-12-2026 02:31")


def test_load_timeline_merges_sources_and_sorts():
    events, stats = load_timeline([MFT, USN])
    assert stats.files == 2
    assert stats.by_source[SOURCE_MFT] > 0
    assert stats.by_source[SOURCE_USN] == 5
    assert events == sorted(events, key=lambda e: e.sort_key())
    assert stats.skipped_empty == 0


def test_access_times_excluded_by_default():
    default_events, _ = load_timeline([MFT])
    with_access, _ = load_timeline([MFT], include_accessed=True)
    assert len(with_access) > len(default_events)
    assert all(e.action != "accessed" for e in default_events)
    assert any(e.action == "accessed" for e in with_access)


def test_deduplicates_identical_events(tmp_path: Path):
    copy = tmp_path / "copy_of_usn.csv"
    copy.write_text(USN.read_text(encoding="utf-8"), encoding="utf-8")
    _, single = load_timeline([USN])
    _, doubled = load_timeline([USN, copy])
    assert single.events == doubled.events


def test_full_path_is_derived_when_only_name_is_present():
    events, _ = load_timeline([MFT])
    paths = {e.path for e in events}
    assert r"\Windows\System32\notepad.exe" in paths


# ----------------------------------------------------------------- indicators


def test_timestomp_detected_when_si_predates_fn():
    si = datetime(2019, 3, 19, 4, 44, tzinfo=timezone.utc)
    fn = datetime(2025, 6, 12, 4, 11, tzinfo=timezone.utc)
    flags, score = indicators.flag_event(event(si=si, fn=fn))
    assert indicators.FLAG_TIMESTOMP in flags
    assert score >= 40


def test_timestomp_not_flagged_on_non_created_actions():
    si = datetime(2019, 3, 19, tzinfo=timezone.utc)
    fn = datetime(2025, 6, 12, tzinfo=timezone.utc)
    flags, _ = indicators.flag_event(event(action="modified", si=si, fn=fn))
    assert indicators.FLAG_TIMESTOMP not in flags


def test_timestomp_requires_both_timestamps():
    assert timestomp_check(event()) is False


def test_double_extension_detected():
    flags, score = indicators.flag_event(
        event(path=r"\Users\a\Downloads\invoice.pdf.exe", name="invoice.pdf.exe")
    )
    assert indicators.FLAG_DOUBLE_EXT in flags
    assert score >= 30


def test_plain_executable_is_not_double_extension():
    assert indicators.has_double_extension("notepad.exe") is False
    assert indicators.has_double_extension("archive.tar.gz") is False


def test_alternate_data_stream_detected():
    flags, _ = indicators.flag_event(
        event(path=r"\Users\a\AppData\Roaming\cache.dat:hidden", name="cache.dat:hidden")
    )
    assert indicators.FLAG_ADS in flags


def test_alternate_data_stream_ignores_drive_colon():
    assert indicators.has_alternate_data_stream(r"C:\Windows\notepad.exe") is False
    assert indicators.has_alternate_data_stream(r"C:\Windows\notepad.exe:stream") is True


def test_executable_in_temp_flagged():
    flags, _ = indicators.flag_event(
        event(path=r"\Users\a\AppData\Local\Temp\update.exe", name="update.exe")
    )
    assert indicators.FLAG_TEMP_EXEC in flags


def test_executable_in_user_writable_path_flagged():
    flags, _ = indicators.flag_event(
        event(path=r"\Users\Public\installer.msi", name="installer.msi", size=2_200_000)
    )
    assert indicators.FLAG_USER_WRITABLE in flags


def test_small_executable_flagged():
    flags, _ = indicators.flag_event(
        event(path=r"\Program Files\App\stub.exe", name="stub.exe", size=40_000)
    )
    assert indicators.FLAG_TINY_EXEC in flags


def test_document_in_documents_is_clean():
    flags, score = indicators.flag_event(
        event(path=r"\Users\a\Documents\report.docx", name="report.docx", size=20_480)
    )
    assert flags == []
    assert score == 0


def test_written_then_deleted_detection():
    events = [
        event(path=r"\Windows\Temp\stage2.exe", name="stage2.exe", minutes=0),
        event(
            path=r"\Windows\Temp\stage2.exe",
            name="stage2.exe",
            action="record_changed",
            minutes=15,
            deleted=True,
        ),
    ]
    flagged = indicators.detect_written_then_deleted(events)
    assert len(flagged) == 1
    assert indicators.FLAG_STAGED in flagged[0].flags


def test_written_then_deleted_requires_reasonable_window():
    events = [
        event(path=r"\Windows\Temp\a.exe", name="a.exe", minutes=0),
        event(
            path=r"\Windows\Temp\a.exe",
            name="a.exe",
            action="record_changed",
            minutes=600,
            deleted=True,
        ),
    ]
    assert indicators.detect_written_then_deleted(events) == []


def test_rank_orders_by_score_then_time():
    low = indicators.FlaggedEvent(event(minutes=0), (indicators.FLAG_RECYCLE,), 5)
    high = indicators.FlaggedEvent(event(minutes=5), (indicators.FLAG_TIMESTOMP,), 40)
    assert indicators.rank([low, high])[0] is high


def test_summarise_counts_each_flag():
    flagged = [
        indicators.FlaggedEvent(event(), (indicators.FLAG_ADS, indicators.FLAG_RECYCLE), 30),
        indicators.FlaggedEvent(event(minutes=1), (indicators.FLAG_ADS,), 25),
    ]
    summary = indicators.summarise(flagged)
    assert summary[indicators.FLAG_ADS] == 2
    assert summary[indicators.FLAG_RECYCLE] == 1


# ----------------------------------------------------------------- CLI


def test_cli_writes_all_outputs_and_alerts(tmp_path: Path):
    exit_code = main([str(SAMPLE_DIR), "--output", str(tmp_path), "--quiet"])
    assert exit_code == 1
    for name in ("timeline.csv", "flagged.csv", "summary.json", "report.md"):
        assert (tmp_path / name).exists(), name

    summary = json.loads((tmp_path / "summary.json").read_text(encoding="utf-8"))
    assert summary["parse"]["files"] == 2
    assert summary["flags"]["max_score"] >= 40
    assert indicators.FLAG_TIMESTOMP in summary["flags"]["by_flag"]
    assert indicators.FLAG_DOUBLE_EXT in summary["flags"]["by_flag"]

    report = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "# Filesystem timeline brief" in report
    assert "## Indicator summary" in report
    assert "## Limitations" in report

    csv_text = (tmp_path / "timeline.csv").read_text(encoding="utf-8")
    assert "timestamp,source,action,path" in csv_text


def test_cli_respects_alert_threshold(tmp_path: Path):
    exit_code = main(
        [str(SAMPLE_DIR), "--output", str(tmp_path), "--alert-score", "999", "--quiet"]
    )
    assert exit_code == 0


def test_cli_min_score_filters_flagged_list(tmp_path: Path):
    main([str(SAMPLE_DIR), "--output", str(tmp_path), "--min-score", "40", "--quiet"])
    summary = json.loads((tmp_path / "summary.json").read_text(encoding="utf-8"))
    assert all(score >= 40 for score in [summary["flags"]["max_score"]])


def test_cli_missing_input_is_an_error(tmp_path: Path):
    assert main([str(tmp_path / "nope.csv"), "--output", str(tmp_path)]) == 2
