"""Filesystem timeline building and triage for DFIR.

Parses $MFT, USN journal and shortcut CSV exports into one chronological, de-duplicated
timeline and ranks entries using explainable heuristic indicators.
"""

from __future__ import annotations

__version__ = "1.0.0"

from .indicators import FlaggedEvent, flag_event, flag_timeline, rank
from .parser import TimelineEvent, load_timeline, parse_timestamp, timestomp_check
from .report import write_outputs

__all__ = [
    "FlaggedEvent",
    "TimelineEvent",
    "flag_event",
    "flag_timeline",
    "load_timeline",
    "parse_timestamp",
    "rank",
    "timestomp_check",
    "write_outputs",
    "__version__",
]
