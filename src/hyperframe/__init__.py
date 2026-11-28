"""
Provides a pure-Python HTTP/2 framing layer.
"""
from __future__ import annotations

from .history import (
    ConnectionHistoryAnalyzer,
    Direction,
    EvidenceRef,
    FrameChunk,
    FrameRecord,
    HistoryAnalysis,
    ReplayAssessment,
    ReplayPolicy,
    RequestAnalysis,
    RequestInfo,
    RequestMetadata,
    RequestOutcome,
    analyze_connection,
    analyze_connection_history,
    analyze_history,
)

__version__ = "6.2.0+dev"

__all__ = [
    "ConnectionHistoryAnalyzer",
    "Direction",
    "EvidenceRef",
    "FrameChunk",
    "FrameRecord",
    "HistoryAnalysis",
    "ReplayAssessment",
    "ReplayPolicy",
    "RequestAnalysis",
    "RequestInfo",
    "RequestMetadata",
    "RequestOutcome",
    "analyze_connection",
    "analyze_connection_history",
    "analyze_history",
]
