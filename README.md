# mft-timeline

Build a single, de-duplicated filesystem timeline from `$MFT`, USN journal, and
shortcut CSV exports, then rank the entries that actually deserve an analyst's
attention.

Pure Python standard library. Runs offline against evidence copies.

```
$ python -m mft_timeline sample_data -o out
records read    : 16
timeline events : 38
sources         : mft=33, usn=5
flagged events  : 28 (max score 55)
  small_executable         15
  executable_in_temp       9
  executable_in_user_writable_path 7
  double_extension         4
  alternate_data_stream    3
  recycle_bin              3
  timestomp_suspected      1
timeline_csv  : out\timeline.csv
flagged_csv   : out\flagged.csv
summary_json  : out\summary.json
report_md     : out\report.md
```

## Why this exists

A raw `$MFT` export is tens of thousands of rows of noise. The hard part of
filesystem forensics is not parsing it, it is deciding which twenty rows explain
the intrusion. Two things make that tractable:

1. **One clock.** Creation, modification, record-change, USN and shortcut events
   are normalised into a single UTC timeline that de-duplicates overlapping
   exports.
2. **Explainable ranking.** Every indicator is a one-sentence claim an analyst can
   defend in a report — with the reasoning attached, not a black-box score.

Nothing here declares a host compromised. It narrows the review surface and
preserves the evidence trail.

## Inputs

Any CSV with a header row. Column names are normalised (`Created0x10`,
`created_0x10`, `Created SI` all resolve), so exports need no rework.

| Source | Recognised by | Typical producer |
| --- | --- | --- |
| `$MFT` | `Created0x10`, `ParentPath`, `EntryNumber` columns | MFTECmd, `MFTECmd.exe -f $MFT --csv out` |
| USN journal | `UsnJournal` in the filename, or `UpdateReasons` column | `MFTECmd.exe -f $J --csv out` |
| Shortcuts | `TargetPath`, `LocalPath`, `SourceFile` columns | LECmd |

Timestamps may be ISO 8601 with `Z`/offset, MFTECmd's
`YYYY-MM-DD HH:MM:SS.fffffff`, or plain `YYYY-MM-DD HH:MM:SS`. Values that cannot
be parsed are counted and dropped, never guessed.

## Usage

```bash
python -m mft_timeline <files-or-dirs> [options]
```

| Option | Default | Effect |
| --- | --- | --- |
| `-o, --output DIR` | `out` | Output directory |
| `--include-accessed` | off | Include last-access times (see limitations) |
| `--top N` | `20` | Entries listed in the Markdown review list |
| `--min-score N` | `1` | Drop flagged entries below this score |
| `--alert-score N` | `40` | Exit 1 when an entry reaches this score |
| `--quiet` | off | Suppress console summary |

Exit codes: `0` nothing at or above `--alert-score`, `1` alert reached, `2` input error.

## Outputs

- `timeline.csv` — every event: timestamp, source, action, path, size, deleted
  flag, indicators, reason. This is the artefact you cite in a report.
- `flagged.csv` — ranked review list only.
- `summary.json` — parse counters, time range, indicator counts, max score.
- `report.md` — analyst brief: coverage, indicator summary, review table, and a
  limitations section.

## Indicators

| Indicator | Weight | Claim |
| --- | --- | --- |
| `timestomp_suspected` | 40 | $SI creation predates $FN creation, so metadata was rewritten |
| `double_extension` | 30 | Executable wearing a document extension (`invoice.pdf.exe`) |
| `alternate_data_stream` | 25 | NTFS ADS present in the path |
| `executable_in_temp` | 25 | Executable written to a temp directory |
| `staged` | 20 | File created, then deleted, within one hour |
| `executable_in_user_writable_path` | 15 | AppData, Downloads, Desktop, ProgramData, Users\Public, PerfLogs |
| `small_executable` | 10 | Executable under 200 KB — loaders and stagers are small |
| `recycle_bin` | 5 | Path inside `$Recycle.Bin` or `$Extend` |

Weights are a prioritisation heuristic for a review queue, not a probability.
They are deliberately round numbers so nobody mistakes them for a measurement.

### Why the timestomp check works

`$STANDARD_INFORMATION` ($SI) timestamps can be set from user mode — a `SetFileTime`
call rewrites them. `$FILE_NAME` ($FN) timestamps are not normally writable. So a
file whose $SI creation time sits *before* its $FN creation time has had its
metadata manipulated. This implementation compares the two with a one-second
tolerance and only evaluates creation events.

## Design notes

- **Access times are off by default.** NTFS disables or lazily updates last-access
  time on modern Windows, so including it inflates the timeline with artefacts of
  reading the evidence itself.
- **`deleted` comes from the record state**, i.e. the `Flags`/`InUse` column when
  the export provides one. Without that column only `$Recycle.Bin`/`$Extend` paths
  are treated as deleted — stated rather than silently assumed.
- **De-duplication is keyed on `(timestamp, source, action, path)`**, so exporting
  the same range twice does not inflate counts, while genuinely distinct events on
  the same path survive.
- **Rules live in `indicators.py` as pure functions**, so each one is unit-tested
  including its negative case (a document in Documents scores zero).

## Status and limitations

27 unit tests, validated against the two sample exports in `sample_data/`.
**Not validated against a real MFT** — that is the honest state, and the reason the
README lists what could mislead an analyst:

- `$FN` timestamps can be 0 or absent depending on the tool used; the timestomp
  check then reports nothing rather than guessing.
- MFT record reuse can attach an old creation time to a reused entry; correlate
  with USN before concluding.
- Clock skew between sources is not corrected. If the USN and MFT ranges disagree
  by minutes, that is worth investigating, not normalising away.
- Indicators are path- and metadata-based. File content, signatures, and
  execution context (Prefetch, Amcache, 4688) are out of scope.

## Roadmap

- [ ] Prefetch / Amcache ingestion for execution evidence
- [ ] Automatic clock-skew report between sources
- [ ] Sigma-style rule file so indicators can be tuned without editing code
- [ ] HTML timeline with filtering

## License

MIT — see [LICENSE](LICENSE).
