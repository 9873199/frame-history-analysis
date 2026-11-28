"""
Offline analysis of captured HTTP/2 connection histories.

The analyzer in this module is deliberately conservative.  It reconstructs
stream state from frames that were actually captured, and it never turns an
absence of evidence into proof that a request was not processed.  In
particular, ``last_stream_id`` from GOAWAY is applied only to streams initiated
by the peer of the GOAWAY sender.
"""
from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from itertools import pairwise
from typing import cast

from .exceptions import HyperframeError
from .frame import (
    ContinuationFrame,
    DataFrame,
    Frame,
    GoAwayFrame,
    HeadersFrame,
    PushPromiseFrame,
    RstStreamFrame,
)

DEFAULT_CONNECTION_ID = "default"
"""The connection identity used when the caller does not provide one."""

REFUSED_STREAM = 0x7
"""HTTP/2 REFUSED_STREAM error code."""

_FRAME_NAMES = {
    0x0: "DATA",
    0x1: "HEADERS",
    0x2: "PRIORITY",
    0x3: "RST_STREAM",
    0x4: "SETTINGS",
    0x5: "PUSH_PROMISE",
    0x6: "PING",
    0x7: "GOAWAY",
    0x8: "WINDOW_UPDATE",
    0x9: "CONTINUATION",
    0xA: "ALTSVC",
}

_DIRECTION_ALIASES = {
    "c": "client",
    "c2s": "client",
    "client": "client",
    "client_to_server": "client",
    "client-to-server": "client",
    "request": "client",
    "s": "server",
    "s2c": "server",
    "server": "server",
    "server_to_client": "server",
    "server-to-client": "server",
    "response": "server",
}


class Direction(str, Enum):  # noqa: UP042
    """The endpoint that sent a captured frame."""

    CLIENT = "client"
    SERVER = "server"

    @property
    def opposite(self) -> Direction:
        """Return the other endpoint."""
        return Direction.SERVER if self is Direction.CLIENT else Direction.CLIENT

    @classmethod
    def coerce(cls, value: Direction | str | int) -> Direction:
        """Convert common client/server direction spellings to a direction."""
        if isinstance(value, cls):
            return value
        if isinstance(value, int):
            if value == 0:
                return cls.CLIENT
            if value == 1:
                return cls.SERVER
        if isinstance(value, str):
            key = value.strip().lower()
            try:
                return cls(_DIRECTION_ALIASES[key])
            except KeyError:
                try:
                    return cls(key)
                except ValueError:
                    pass
        msg = f"Unknown HTTP/2 direction: {value!r}"
        raise ValueError(msg)


class RequestOutcome(str, Enum):  # noqa: UP042
    """What the captured history proves about a request."""

    NOT_PROCESSED = "not_processed"
    RESPONSE_RECEIVED = "response_received"
    UNKNOWN = "unknown"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"

    #: Human-readable alias for UNKNOWN.
    PROCESSING_UNKNOWN = "unknown"  # noqa: PIE796


class StreamState(str, Enum):  # noqa: UP042
    """The reconstructed HTTP/2 stream state."""

    IDLE = "idle"
    UNKNOWN = "unknown"
    RESERVED = "reserved"
    OPEN = "open"
    HALF_CLOSED_CLIENT = "half_closed_client"
    HALF_CLOSED_SERVER = "half_closed_server"
    CLOSED = "closed"
    RESET = "reset"


class ReplayRisk(str, Enum):  # noqa: UP042
    """The side-effect risk of following a replay assessment."""

    NONE = "none"
    DUPLICATE_EFFECT = "duplicate_effect"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class FrameRecord:
    """
    A directional chunk of raw HTTP/2 frame bytes.

    A chunk may contain multiple frames, part of a frame, or exactly one frame.
    ``sequence`` is an optional caller-supplied capture order.  ``gap_before``
    tells the analyzer that captured bytes are missing immediately before this
    chunk.
    """

    direction: Direction | str
    data: bytes | bytearray | memoryview
    connection_id: str = DEFAULT_CONNECTION_ID
    sequence: int | None = None
    gap_before: bool = False

    @property
    def raw_data(self) -> bytes:
        """Return an immutable copy of the chunk payload."""
        if isinstance(self.data, bytes):
            return self.data
        return bytes(self.data)


#: Backwards-compatible spelling for callers that think in log chunks.
FrameChunk = FrameRecord


@dataclass(frozen=True, slots=True)
class RequestInfo:
    """Caller-supplied information about a request stream."""

    stream_id: int
    method: str | None = None
    body_replayable: bool = True
    connection_id: str = DEFAULT_CONNECTION_ID
    request_id: str | None = None

    @property
    def replayable_body(self) -> bool:
        """Alias for :attr:`body_replayable`."""
        return self.body_replayable


#: Alias used by callers that call the supplied request data metadata.
RequestMetadata = RequestInfo


@dataclass(frozen=True, slots=True)
class EvidenceRef:
    """
    A stable location for a captured frame.

    ``frame_index`` and ``byte_offset`` are relative to a single connection and
    direction, so splitting the same bytes into different log chunks does not
    change the evidence identity.
    """

    connection_id: str
    direction: Direction
    frame_type: str
    frame_type_id: int | None
    stream_id: int
    frame_index: int
    byte_offset: int
    frame_length: int
    role: str

    @property
    def offset(self) -> int:
        """Alias for :attr:`byte_offset`."""
        return self.byte_offset

    def with_role(self, role: str) -> EvidenceRef:
        """Return the same frame location with a different evidence role."""
        return EvidenceRef(
            connection_id=self.connection_id,
            direction=self.direction,
            frame_type=self.frame_type,
            frame_type_id=self.frame_type_id,
            stream_id=self.stream_id,
            frame_index=self.frame_index,
            byte_offset=self.byte_offset,
            frame_length=self.frame_length,
            role=role,
        )

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation."""
        return {
            "connection_id": self.connection_id,
            "direction": self.direction.value,
            "frame_type": self.frame_type,
            "frame_type_id": self.frame_type_id,
            "stream_id": self.stream_id,
            "frame_index": self.frame_index,
            "byte_offset": self.byte_offset,
            "frame_length": self.frame_length,
            "role": self.role,
        }


@dataclass(frozen=True, slots=True)
class ParseIssue:
    """A capture problem found while rebuilding a directional byte stream."""

    connection_id: str
    direction: Direction
    byte_offset: int
    frame_index: int
    message: str

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation."""
        return {
            "connection_id": self.connection_id,
            "direction": self.direction.value,
            "byte_offset": self.byte_offset,
            "frame_index": self.frame_index,
            "message": self.message,
        }


@dataclass(frozen=True, slots=True)
class GoAwayInfo:
    """A captured GOAWAY frame and its boundary."""

    direction: Direction
    last_stream_id: int
    error_code: int
    evidence: EvidenceRef

    @property
    def sender(self) -> Direction:
        """Alias for :attr:`direction`."""
        return self.direction

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation."""
        return {
            "direction": self.direction.value,
            "last_stream_id": self.last_stream_id,
            "error_code": self.error_code,
            "evidence": self.evidence.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class ReplayPolicy:
    """The caller's policy for deciding whether a request may be replayed."""

    idempotent_methods: frozenset[str] = field(
        default_factory=lambda: frozenset({"GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"}),
    )
    retry_unknown_idempotent: bool = False
    retry_insufficient_idempotent: bool = False
    allow_unknown: bool = False
    allow_insufficient_evidence: bool = False
    allow_non_replayable_body: bool = False

    def __post_init__(self) -> None:
        methods = frozenset(method.strip().upper() for method in self.idempotent_methods if method.strip())
        object.__setattr__(self, "idempotent_methods", methods)

    def method_is_idempotent(self, method: str | None) -> bool | None:
        """Return whether a method is idempotent, or ``None`` if unknown."""
        if method is None:
            return None
        return method.strip().upper() in self.idempotent_methods


@dataclass(frozen=True, slots=True)
class ReplayAssessment:
    """The result of applying a :class:`ReplayPolicy` to a request outcome."""

    allowed: bool
    reason: str
    risk: ReplayRisk
    method_idempotent: bool | None
    body_replayable: bool
    outcome: RequestOutcome

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation."""
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "risk": self.risk.value,
            "method_idempotent": self.method_idempotent,
            "body_replayable": self.body_replayable,
            "outcome": self.outcome.value,
        }


@dataclass(frozen=True, slots=True)
class StreamAnalysis:
    """The reconstructed state of one HTTP/2 stream."""

    stream_id: int
    initiator: Direction
    state: StreamState
    is_server_push: bool
    opened: bool
    client_end_stream: bool
    server_end_stream: bool
    reset_by: Direction | None
    reset_error_code: int | None
    evidence: tuple[EvidenceRef, ...]
    warnings: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation."""
        return {
            "stream_id": self.stream_id,
            "initiator": self.initiator.value,
            "state": self.state.value,
            "is_server_push": self.is_server_push,
            "opened": self.opened,
            "client_end_stream": self.client_end_stream,
            "server_end_stream": self.server_end_stream,
            "reset_by": self.reset_by.value if self.reset_by is not None else None,
            "reset_error_code": self.reset_error_code,
            "evidence": [evidence.to_dict() for evidence in self.evidence],
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True, slots=True)
class RequestAnalysis:
    """An outcome and replay decision for one request stream."""

    connection_id: str
    request_id: str
    stream_id: int
    method: str | None
    body_replayable: bool
    outcome: RequestOutcome
    evidence: tuple[EvidenceRef, ...]
    replay: ReplayAssessment
    stream_state: StreamState
    warnings: tuple[str, ...]

    @property
    def replay_allowed(self) -> bool:
        """Whether the replay policy permits a replay."""
        return self.replay.allowed

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation."""
        return {
            "connection_id": self.connection_id,
            "request_id": self.request_id,
            "stream_id": self.stream_id,
            "method": self.method,
            "body_replayable": self.body_replayable,
            "outcome": self.outcome.value,
            "evidence": [evidence.to_dict() for evidence in self.evidence],
            "replay": self.replay.to_dict(),
            "stream_state": self.stream_state.value,
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True, slots=True)
class ConnectionAnalysis:
    """The analysis for a single connection identity."""

    connection_id: str
    capture_complete: bool
    requests: tuple[RequestAnalysis, ...]
    streams: tuple[StreamAnalysis, ...]
    goaways: tuple[GoAwayInfo, ...]
    issues: tuple[ParseIssue, ...]
    warnings: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation."""
        return {
            "connection_id": self.connection_id,
            "capture_complete": self.capture_complete,
            "requests": [request.to_dict() for request in self.requests],
            "streams": [stream.to_dict() for stream in self.streams],
            "goaways": [goaway.to_dict() for goaway in self.goaways],
            "issues": [issue.to_dict() for issue in self.issues],
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True, slots=True)
class HistoryAnalysis:
    """The complete result for one or more connections."""

    connections: tuple[ConnectionAnalysis, ...]

    @property
    def requests(self) -> tuple[RequestAnalysis, ...]:
        """Return all request analyses across connections."""
        return tuple(
            request
            for connection in self.connections
            for request in connection.requests
        )

    def connection(self, connection_id: str) -> ConnectionAnalysis | None:
        """Return the analysis for ``connection_id``, if present."""
        for connection in self.connections:
            if connection.connection_id == connection_id:
                return connection
        return None

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation."""
        return {
            "connections": [connection.to_dict() for connection in self.connections],
        }

    def to_json(self) -> str:
        """Serialize the analysis to deterministic JSON."""
        return json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True)


@dataclass(frozen=True, slots=True)
class _NormalizedRecord:
    connection_id: str
    direction: Direction
    data: bytes
    sequence: int | None
    gap_before: bool
    input_index: int


@dataclass(frozen=True, slots=True)
class _NormalizedRequest:
    connection_id: str
    stream_id: int
    method: str | None
    body_replayable: bool
    request_id: str


@dataclass(frozen=True, slots=True)
class _Chunk:
    data: bytes
    gap_before: bool
    input_index: int
    order: tuple[int, int]


@dataclass(frozen=True, slots=True)
class _SegmentChunk:
    data: bytes
    start: int
    end: int
    order: tuple[int, int]


@dataclass(frozen=True, slots=True)
class _ParsedFrame:
    frame: Frame
    evidence: EvidenceRef
    order: tuple[int, int, int]


@dataclass(frozen=True, slots=True)
class _GoAwayEvent:
    info: GoAwayInfo
    order: tuple[int, int, int]


@dataclass
class _Stream:
    stream_id: int
    initiator: Direction
    declared_request: bool = False
    declared_invalid: bool = False
    is_server_push: bool = False
    opened: bool = False
    reserved: bool = False
    missing_open: bool = False
    push_promise_evidence: EvidenceRef | None = None
    opened_evidence: EvidenceRef | None = None
    request_headers: list[EvidenceRef] = field(default_factory=list)
    response_headers: EvidenceRef | None = None
    client_end_stream: bool = False
    server_end_stream: bool = False
    client_end_evidence: EvidenceRef | None = None
    server_end_evidence: EvidenceRef | None = None
    reset_by: Direction | None = None
    reset_error_code: int | None = None
    reset_evidence: EvidenceRef | None = None
    reset_order: tuple[int, int, int] | None = None
    response_order: tuple[int, int, int] | None = None
    contradiction_order: tuple[int, int, int] | None = None
    observed_frames: list[EvidenceRef] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    server_data_without_headers: bool = False

    def add_warning(self, warning: str) -> None:
        """Add a warning once, preserving discovery order."""
        if warning not in self.warnings:
            self.warnings.append(warning)

    def contradict(self, order: tuple[int, int, int], warning: str) -> None:
        """Mark a sequence contradiction and its earliest position."""
        self.add_warning(warning)
        if self.contradiction_order is None or order < self.contradiction_order:
            self.contradiction_order = order

    def state(self) -> StreamState:  # noqa: PLR0911
        """Reconstruct the stream state from captured lifecycle events."""
        if self.reset_order is not None or self.reset_by is not None:
            return StreamState.RESET
        if self.client_end_stream and self.server_end_stream:
            return StreamState.CLOSED
        if self.client_end_stream:
            return StreamState.HALF_CLOSED_CLIENT
        if self.server_end_stream:
            return StreamState.HALF_CLOSED_SERVER
        if self.opened:
            return StreamState.OPEN
        if self.reserved:
            return StreamState.RESERVED
        if self.observed_frames:
            return StreamState.UNKNOWN
        return StreamState.IDLE

    def all_evidence(self) -> tuple[EvidenceRef, ...]:
        """Return lifecycle evidence in a stable order."""
        evidence: list[EvidenceRef] = []
        if self.push_promise_evidence is not None:
            evidence.append(self.push_promise_evidence)
        if self.opened_evidence is not None:
            evidence.append(self.opened_evidence)
        evidence.extend(self.request_headers)
        if self.response_headers is not None:
            evidence.append(self.response_headers)
        if self.client_end_evidence is not None:
            evidence.append(self.client_end_evidence)
        if self.server_end_evidence is not None:
            evidence.append(self.server_end_evidence)
        if self.reset_evidence is not None:
            evidence.append(self.reset_evidence)
        for frame in self.observed_frames:
            if frame not in evidence:
                evidence.append(frame)
        return tuple(evidence)


class _ConnectionBuilder:
    """Mutable per-call reconstruction state for one connection."""

    def __init__(  # noqa: PLR0913
        self,
        connection_id: str,
        parsed_frames: Sequence[_ParsedFrame],
        requests: Sequence[_NormalizedRequest],
        issues: Sequence[ParseIssue],
        *,
        capture_complete: bool,
        policy: ReplayPolicy,
    ) -> None:
        self.connection_id = connection_id
        self.parsed_frames = parsed_frames
        self.issues = issues
        self.capture_complete = capture_complete
        self.policy = policy
        self.streams: dict[int, _Stream] = {}
        self.goaway_events: list[_GoAwayEvent] = []
        self.warnings: list[str] = []
        self._pending_header_block: dict[Direction, tuple[int, EvidenceRef]] = {}
        self._max_client_stream = 0
        self._max_server_stream = 0

        for request in requests:
            stream = _Stream(
                stream_id=request.stream_id,
                initiator=Direction.CLIENT,
                declared_request=True,
                missing_open=True,
            )
            if request.stream_id % 2 == 0:
                stream.declared_invalid = True
                stream.add_warning("request_stream_id_must_be_odd")
            self.streams[request.stream_id] = stream

    def add_warning(self, warning: str) -> None:
        """Add a connection warning once."""
        if warning not in self.warnings:
            self.warnings.append(warning)

    def build(self, requests: Sequence[_NormalizedRequest]) -> ConnectionAnalysis:
        """Process all frames and produce the immutable analysis."""
        for parsed in sorted(self.parsed_frames, key=lambda item: item.order):
            self._process_frame(parsed)

        for direction, (stream_id, _) in self._pending_header_block.items():
            self.add_warning(f"incomplete_header_block:{direction.value}:{stream_id}")
            self.capture_complete = False

        request_analyses = tuple(self._analyze_request(request) for request in requests)
        stream_analyses = tuple(
            self._stream_analysis(stream)
            for _, stream in sorted(self.streams.items())
        )
        goaways = tuple(event.info for event in self.goaway_events)

        return ConnectionAnalysis(
            connection_id=self.connection_id,
            capture_complete=self.capture_complete,
            requests=request_analyses,
            streams=stream_analyses,
            goaways=goaways,
            issues=tuple(self.issues),
            warnings=tuple(sorted(self.warnings)),
        )

    def _process_frame(self, parsed: _ParsedFrame) -> None:
        frame = parsed.frame
        direction = parsed.evidence.direction

        if not isinstance(frame, ContinuationFrame):
            pending = self._pending_header_block.pop(direction, None)
            if pending is not None:
                stream_id = pending[0]
                self.add_warning(f"continuation_interleaved:{direction.value}:{stream_id}")
                stream = self.streams.get(stream_id)
                if stream is not None:
                    stream.add_warning("incomplete_header_block")

        if isinstance(frame, HeadersFrame):
            self._on_headers(parsed, frame)
        elif isinstance(frame, DataFrame):
            self._on_data(parsed, frame)
        elif isinstance(frame, RstStreamFrame):
            self._on_rst_stream(parsed, frame)
        elif isinstance(frame, GoAwayFrame):
            self._on_goaway(parsed, frame)
        elif isinstance(frame, PushPromiseFrame):
            self._on_push_promise(parsed, frame)
        elif isinstance(frame, ContinuationFrame):
            self._on_continuation(parsed, frame)

    def _expected_initiator(self, stream_id: int) -> Direction:
        return Direction.CLIENT if stream_id % 2 else Direction.SERVER

    def _ensure_stream(self, stream_id: int) -> _Stream:
        stream = self.streams.get(stream_id)
        if stream is not None:
            return stream

        initiator = self._expected_initiator(stream_id)
        stream = _Stream(
            stream_id=stream_id,
            initiator=initiator,
            is_server_push=initiator is Direction.SERVER,
            missing_open=True,
        )
        self.streams[stream_id] = stream
        return stream

    def _mark_observed(self, stream: _Stream, evidence: EvidenceRef) -> None:
        if evidence not in stream.observed_frames:
            stream.observed_frames.append(evidence)

    def _mark_opened(
        self,
        stream: _Stream,
        direction: Direction,
        order: tuple[int, int, int],
        evidence: EvidenceRef,
    ) -> None:
        if stream.opened:
            return
        if direction is not stream.initiator:
            return

        if direction is Direction.CLIENT:
            if stream.stream_id <= self._max_client_stream:
                stream.contradict(order, "stream_id_not_increasing")
            self._max_client_stream = max(self._max_client_stream, stream.stream_id)
        else:
            if stream.stream_id <= self._max_server_stream:
                stream.contradict(order, "stream_id_not_increasing")
            self._max_server_stream = max(self._max_server_stream, stream.stream_id)

        stream.opened = True
        stream.missing_open = False
        stream.opened_evidence = evidence

    def _set_end_stream(
        self,
        stream: _Stream,
        direction: Direction,
        order: tuple[int, int, int],
        evidence: EvidenceRef,
    ) -> None:
        if direction is Direction.CLIENT:
            if stream.client_end_stream:
                stream.contradict(order, "duplicate_end_stream")
                return
            stream.client_end_stream = True
            stream.client_end_evidence = evidence
        else:
            if stream.server_end_stream:
                stream.contradict(order, "duplicate_end_stream")
                return
            stream.server_end_stream = True
            stream.server_end_evidence = evidence

    def _check_sender_open(
        self,
        stream: _Stream,
        direction: Direction,
        order: tuple[int, int, int],
        evidence: EvidenceRef,
    ) -> bool:
        ended = stream.client_end_stream if direction is Direction.CLIENT else stream.server_end_stream
        if ended:
            stream.contradict(order, "frame_after_end_stream")
        if stream.reset_order is not None:
            stream.contradict(order, "frame_after_rst_stream")
        self._mark_observed(stream, evidence)
        return not ended and stream.reset_order is None

    def _on_headers(self, parsed: _ParsedFrame, frame: HeadersFrame) -> None:  # noqa: C901, PLR0912
        direction = parsed.evidence.direction
        stream = self._ensure_stream(frame.stream_id)
        opened_evidence = parsed.evidence.with_role("stream_open")

        can_continue = self._check_sender_open(
            stream,
            direction,
            parsed.order,
            parsed.evidence.with_role("headers"),
        )
        if not can_continue:
            self._maybe_headers_without_end(parsed, frame, direction)
            return

        if not stream.opened and not stream.reserved:
            if direction is stream.initiator:
                if stream.initiator is Direction.SERVER and stream.push_promise_evidence is None:
                    stream.add_warning("server_stream_without_push_promise")
                self._mark_opened(stream, direction, parsed.order, opened_evidence)
                stream.request_headers.append(parsed.evidence.with_role("request_headers"))
            elif direction is Direction.SERVER and stream.initiator is Direction.CLIENT:
                stream.missing_open = True
                stream.add_warning("missing_request_headers")
                if self._excluded_by_prior_goaway(stream, parsed.order):
                    stream.contradict(parsed.order, "response_after_goaway_exclusion")
                self._mark_response_headers(stream, parsed.order, parsed.evidence)
            elif direction is Direction.CLIENT and stream.initiator is Direction.SERVER:
                stream.contradict(parsed.order, "client_headers_on_server_stream")
        elif stream.reserved and direction is Direction.SERVER and stream.initiator is Direction.SERVER:
            stream.opened = True
            stream.reserved = False
            stream.opened_evidence = opened_evidence
            stream.request_headers.append(parsed.evidence.with_role("request_headers"))
        elif direction is stream.initiator:
            if stream.initiator is Direction.CLIENT:
                stream.request_headers.append(parsed.evidence.with_role("request_headers"))
        elif direction is Direction.SERVER and stream.initiator is Direction.CLIENT:
            if self._excluded_by_prior_goaway(stream, parsed.order):
                stream.contradict(parsed.order, "response_after_goaway_exclusion")
            self._mark_response_headers(stream, parsed.order, parsed.evidence)
        elif direction is Direction.CLIENT and stream.initiator is Direction.SERVER:
            stream.contradict(parsed.order, "client_headers_on_server_stream")

        if "END_STREAM" in frame.flags:
            self._set_end_stream(
                stream,
                direction,
                parsed.order,
                parsed.evidence.with_role(
                    "request_end_stream" if direction is Direction.CLIENT else "response_end_stream",
                ),
            )

        self._maybe_headers_without_end(parsed, frame, direction)

    def _maybe_headers_without_end(
        self,
        parsed: _ParsedFrame,
        frame: HeadersFrame,
        direction: Direction,
    ) -> None:
        if "END_HEADERS" not in frame.flags:
            self._pending_header_block[direction] = (
                frame.stream_id,
                parsed.evidence.with_role("header_block_start"),
            )

    def _mark_response_headers(
        self,
        stream: _Stream,
        order: tuple[int, int, int],
        evidence: EvidenceRef,
    ) -> None:
        if stream.response_headers is None or order < self._get_response_order(stream):
            stream.response_headers = evidence.with_role("response_headers")
            stream.response_order = order

    @staticmethod
    def _get_response_order(stream: _Stream) -> tuple[int, int, int]:
        if stream.response_order is None:
            return (2**63 - 1, 2**63 - 1, 2**63 - 1)
        return stream.response_order

    def _on_data(self, parsed: _ParsedFrame, frame: DataFrame) -> None:
        direction = parsed.evidence.direction
        stream = self._ensure_stream(frame.stream_id)
        can_continue = self._check_sender_open(stream, direction, parsed.order, parsed.evidence)
        if not can_continue:
            return

        if (
            direction is Direction.SERVER
            and stream.initiator is Direction.CLIENT
            and stream.response_headers is None
        ):
            stream.server_data_without_headers = True
            stream.add_warning("response_data_without_headers")

        if "END_STREAM" in frame.flags:
            self._set_end_stream(
                stream,
                direction,
                parsed.order,
                parsed.evidence.with_role(
                    "request_end_stream" if direction is Direction.CLIENT else "response_end_stream",
                ),
            )

    def _on_rst_stream(self, parsed: _ParsedFrame, frame: RstStreamFrame) -> None:
        direction = parsed.evidence.direction
        stream = self._ensure_stream(frame.stream_id)
        evidence = parsed.evidence.with_role("rst_stream")
        self._mark_observed(stream, evidence)

        if stream.reset_order is not None:
            stream.contradict(parsed.order, "multiple_rst_stream")
            return
        if not stream.opened and not stream.reserved:
            stream.missing_open = True
            stream.add_warning("rst_stream_on_unopened_stream")

        stream.reset_by = direction
        stream.reset_error_code = frame.error_code
        stream.reset_evidence = evidence
        stream.reset_order = parsed.order

    def _on_goaway(self, parsed: _ParsedFrame, frame: GoAwayFrame) -> None:
        evidence = parsed.evidence.with_role("goaway")
        info = GoAwayInfo(
            direction=parsed.evidence.direction,
            last_stream_id=frame.last_stream_id,
            error_code=frame.error_code,
            evidence=evidence,
        )
        self.goaway_events.append(_GoAwayEvent(info=info, order=parsed.order))

        previous = [
            event.info
            for event in self.goaway_events[:-1]
            if event.info.direction is info.direction
        ]
        if previous and info.last_stream_id > previous[-1].last_stream_id:
            self.add_warning(f"goaway_last_stream_id_increased:{info.direction.value}")

    def _on_push_promise(self, parsed: _ParsedFrame, frame: PushPromiseFrame) -> None:
        direction = parsed.evidence.direction
        parent = self._ensure_stream(frame.stream_id)
        self._mark_observed(parent, parsed.evidence.with_role("push_promise"))

        if direction is not Direction.SERVER:
            self.add_warning("push_promise_from_client")
            parent.contradict(parsed.order, "push_promise_from_client")
        if parent.initiator is not Direction.CLIENT:
            parent.add_warning("push_promise_on_server_stream")
        if not parent.opened:
            parent.missing_open = True

        promised = self.streams.get(frame.promised_stream_id)
        if promised is None:
            promised = _Stream(
                stream_id=frame.promised_stream_id,
                initiator=Direction.SERVER,
                is_server_push=True,
                reserved=True,
                missing_open=False,
            )
            self.streams[frame.promised_stream_id] = promised
        else:
            if promised.push_promise_evidence is not None:
                promised.contradict(parsed.order, "multiple_push_promises")
            if promised.opened or promised.reset_order is not None:
                promised.contradict(parsed.order, "stream_reuse")
            promised.is_server_push = True
            promised.reserved = True

        promised.push_promise_evidence = parsed.evidence.with_role("push_promise")
        promised.request_headers = []
        promised.missing_open = False
        self._mark_observed(promised, promised.push_promise_evidence)
        if frame.promised_stream_id <= self._max_server_stream:
            promised.contradict(parsed.order, "stream_id_not_increasing")
        self._max_server_stream = max(self._max_server_stream, frame.promised_stream_id)

    def _on_continuation(self, parsed: _ParsedFrame, frame: ContinuationFrame) -> None:
        direction = parsed.evidence.direction
        pending = self._pending_header_block.get(direction)
        stream = self._ensure_stream(frame.stream_id)
        self._mark_observed(stream, parsed.evidence.with_role("continuation"))

        if pending is None:
            stream.contradict(parsed.order, "continuation_without_headers")
        elif pending[0] != frame.stream_id:
            stream.contradict(parsed.order, "continuation_stream_mismatch")
            self._pending_header_block.pop(direction, None)
        elif "END_HEADERS" in frame.flags:
            self._pending_header_block.pop(direction, None)

    def _relevant_goaways(self, stream: _Stream) -> tuple[_GoAwayEvent, ...]:
        return tuple(
            event
            for event in self.goaway_events
            if event.info.direction is stream.initiator.opposite
        )

    def _excluded_by_prior_goaway(
        self,
        stream: _Stream,
        order: tuple[int, int, int],
    ) -> bool:
        prior = [
            event
            for event in self._relevant_goaways(stream)
            if event.order < order
        ]
        return bool(prior) and stream.stream_id > prior[-1].info.last_stream_id

    def _goaway_verdict(self, stream: _Stream) -> tuple[str, tuple[EvidenceRef, ...]]:
        events = self._relevant_goaways(stream)
        if not events:
            return "none", ()

        boundaries = [event.info.last_stream_id for event in events]
        evidence = tuple(event.info.evidence for event in events)
        monotonic = all(
            later <= earlier
            for earlier, later in pairwise(boundaries)
        )
        stream_id = stream.stream_id

        if monotonic:
            final_boundary = boundaries[-1]
            return ("excluded" if stream_id > final_boundary else "included"), evidence

        if all(stream_id > boundary for boundary in boundaries):
            return "excluded", evidence
        if all(stream_id <= boundary for boundary in boundaries):
            return "included", evidence
        return "conflict", evidence

    def _direct_reset_verdict(self, stream: _Stream) -> tuple[bool, EvidenceRef | None]:
        if (
            stream.reset_by is not None
            and stream.reset_by is stream.initiator.opposite
            and stream.reset_error_code == REFUSED_STREAM
        ):
            return True, stream.reset_evidence
        return False, None

    def _analyze_request(self, request: _NormalizedRequest) -> RequestAnalysis:  # noqa: C901, PLR0912
        stream = self.streams.get(request.stream_id)
        if stream is None:
            stream = _Stream(
                stream_id=request.stream_id,
                initiator=Direction.CLIENT,
                declared_request=True,
                missing_open=True,
            )
            self.streams[request.stream_id] = stream

        warnings = list(stream.warnings)
        if not self.capture_complete:
            warnings.append("capture_incomplete")

        response_order = stream.response_order
        contradiction_order = stream.contradiction_order
        response_is_usable = (
            response_order is not None
            and (contradiction_order is None or response_order < contradiction_order)
            and not stream.declared_invalid
            and not stream.is_server_push
        )

        goaway_verdict, goaway_evidence = self._goaway_verdict(stream)
        reset_verdict, reset_evidence = self._direct_reset_verdict(stream)
        evidence = list(stream.all_evidence())

        if response_is_usable and stream.response_headers is not None:
            outcome = RequestOutcome.RESPONSE_RECEIVED
            evidence = [stream.response_headers]
            if stream.request_headers:
                evidence.insert(0, stream.request_headers[0])
        elif stream.declared_invalid or stream.is_server_push:
            outcome = RequestOutcome.INSUFFICIENT_EVIDENCE
            warnings.append("request_is_not_a_client_request_stream")
        elif contradiction_order is not None:
            outcome = RequestOutcome.INSUFFICIENT_EVIDENCE
        elif reset_verdict and reset_evidence is not None:
            outcome = RequestOutcome.NOT_PROCESSED
            evidence = [reset_evidence]
        elif goaway_verdict == "excluded":
            outcome = RequestOutcome.NOT_PROCESSED
            evidence = list(goaway_evidence)
        elif goaway_verdict == "conflict":
            outcome = RequestOutcome.INSUFFICIENT_EVIDENCE
            warnings.append("goaway_boundaries_are_inconsistent")
            evidence = list(goaway_evidence)
        elif not stream.opened or not stream.request_headers:
            outcome = RequestOutcome.INSUFFICIENT_EVIDENCE
            warnings.append("missing_request_frames")
        elif not self.capture_complete:
            outcome = RequestOutcome.INSUFFICIENT_EVIDENCE
        else:
            outcome = RequestOutcome.UNKNOWN
            if goaway_verdict == "included":
                evidence.extend(goaway_evidence)

        if stream.server_data_without_headers and outcome is RequestOutcome.UNKNOWN:
            warnings.append("response_data_without_response_headers")

        replay = self._assess_replay(
            outcome=outcome,
            method=request.method,
            body_replayable=request.body_replayable,
        )
        return RequestAnalysis(
            connection_id=self.connection_id,
            request_id=request.request_id,
            stream_id=request.stream_id,
            method=request.method,
            body_replayable=request.body_replayable,
            outcome=outcome,
            evidence=_unique_evidence(evidence),
            replay=replay,
            stream_state=stream.state(),
            warnings=tuple(sorted(set(warnings))),
        )

    def _assess_replay(
        self,
        *,
        outcome: RequestOutcome,
        method: str | None,
        body_replayable: bool,
    ) -> ReplayAssessment:
        method_idempotent = self.policy.method_is_idempotent(method)

        if not body_replayable and not self.policy.allow_non_replayable_body:
            return ReplayAssessment(
                allowed=False,
                reason="body_not_replayable",
                risk=ReplayRisk.DUPLICATE_EFFECT,
                method_idempotent=method_idempotent,
                body_replayable=body_replayable,
                outcome=outcome,
            )

        if outcome is RequestOutcome.RESPONSE_RECEIVED:
            return ReplayAssessment(
                allowed=False,
                reason="application_response_already_received",
                risk=ReplayRisk.DUPLICATE_EFFECT,
                method_idempotent=method_idempotent,
                body_replayable=body_replayable,
                outcome=outcome,
            )

        if outcome is RequestOutcome.NOT_PROCESSED:
            return ReplayAssessment(
                allowed=True,
                reason="peer_did_not_process_request",
                risk=ReplayRisk.NONE,
                method_idempotent=method_idempotent,
                body_replayable=body_replayable,
                outcome=outcome,
            )

        if outcome is RequestOutcome.UNKNOWN:
            allowed = self.policy.allow_unknown or (
                method_idempotent is True and self.policy.retry_unknown_idempotent
            )
            return ReplayAssessment(
                allowed=allowed,
                reason=(
                    "unknown_outcome_idempotent_retry"
                    if allowed and method_idempotent
                    else "unknown_outcome"
                ),
                risk=ReplayRisk.DUPLICATE_EFFECT if allowed else ReplayRisk.UNKNOWN,
                method_idempotent=method_idempotent,
                body_replayable=body_replayable,
                outcome=outcome,
            )

        allowed = self.policy.allow_insufficient_evidence or (
            method_idempotent is True and self.policy.retry_insufficient_idempotent
        )
        return ReplayAssessment(
            allowed=allowed,
            reason=(
                "insufficient_evidence_idempotent_retry"
                if allowed and method_idempotent
                else "insufficient_evidence"
            ),
            risk=ReplayRisk.UNKNOWN,
            method_idempotent=method_idempotent,
            body_replayable=body_replayable,
            outcome=outcome,
        )

    @staticmethod
    def _stream_analysis(stream: _Stream) -> StreamAnalysis:
        return StreamAnalysis(
            stream_id=stream.stream_id,
            initiator=stream.initiator,
            state=stream.state(),
            is_server_push=stream.is_server_push,
            opened=stream.opened,
            client_end_stream=stream.client_end_stream,
            server_end_stream=stream.server_end_stream,
            reset_by=stream.reset_by,
            reset_error_code=stream.reset_error_code,
            evidence=_unique_evidence(stream.all_evidence()),
            warnings=tuple(sorted(set(stream.warnings))),
        )


def _unique_evidence(evidence: Iterable[EvidenceRef]) -> tuple[EvidenceRef, ...]:
    unique: list[EvidenceRef] = []
    for item in evidence:
        if item not in unique:
            unique.append(item)
    return tuple(unique)


def _first(mapping: Mapping[str, object], *names: str) -> object | None:
    for name in names:
        if name in mapping:
            return mapping[name]
    return None


def _normalise_connection_id(value: object, fallback: str | None) -> str:
    if value is None:
        return fallback or DEFAULT_CONNECTION_ID
    return str(value)


def _normalise_record(  # noqa: C901, PLR0912, PLR0915
    item: object,
    *,
    default_connection_id: str | None,
    default_direction: Direction | str | int | None,
    input_index: int,
) -> _NormalizedRecord:
    direction_value: object | None = None
    connection_value: object | None = None
    sequence_value: object | None = None
    gap_value: object | None = None
    data_value: object | None = None

    if isinstance(item, FrameRecord):
        direction_value = item.direction
        connection_value = item.connection_id
        sequence_value = item.sequence
        gap_value = item.gap_before
        data_value = item.raw_data
    elif isinstance(item, Mapping):
        direction_value = _first(item, "direction", "dir", "side")
        connection_value = _first(
            item,
            "connection_id",
            "connection",
            "conn_id",
            "conn",
            "connection_key",
        )
        sequence_value = _first(item, "sequence", "seq", "capture_order")
        gap_value = _first(item, "gap_before", "gap", "missing_before")
        data_value = _first(
            item,
            "data",
            "raw",
            "raw_data",
            "raw_frame",
            "frame_bytes",
            "frame",
            "bytes",
            "payload",
            "chunk",
        )
    elif isinstance(item, (bytes, bytearray, memoryview)):
        data_value = item
    elif isinstance(item, Sequence) and not isinstance(item, str):
        values = list(cast("Sequence[object]", item))
        if len(values) < 2:
            msg = "Frame record sequences must contain direction and data"
            raise ValueError(msg)

        direction_index: int | None = None
        for index, value in enumerate(values):
            try:
                Direction.coerce(cast("Direction | str | int", value))
            except (TypeError, ValueError):
                continue
            direction_index = index
            break

        data_index: int | None = None
        for index, value in enumerate(values):
            if isinstance(value, (bytes, bytearray, memoryview)):
                data_index = index
                break
        if data_index is None:
            msg = "Frame record sequences must contain raw frame bytes"
            raise ValueError(msg)

        direction_value = values.pop(direction_index) if direction_index is not None else default_direction
        adjusted_data_index = data_index - 1 if direction_index is not None and direction_index < data_index else data_index
        data_value = values.pop(adjusted_data_index)
        if values:
            connection_value = values.pop(0)
        if values:
            sequence_value = values.pop(0)
        if values:
            gap_value = values.pop(0)
    else:
        direction_value = getattr(item, "direction", None)
        connection_value = getattr(item, "connection_id", None)
        sequence_value = getattr(item, "sequence", None)
        gap_value = getattr(item, "gap_before", None)
        data_value = getattr(item, "data", None)

    if data_value is None:
        msg = "Frame record does not contain raw frame bytes"
        raise ValueError(msg)
    if isinstance(data_value, str):
        msg = "Frame record data must be bytes, not str"
        raise TypeError(msg)
    if isinstance(data_value, bytes):
        data = data_value
    elif isinstance(data_value, (bytearray, memoryview)):
        data = bytes(data_value)
    else:
        msg = f"Unsupported frame record data type: {type(data_value).__name__}"
        raise TypeError(msg)

    if direction_value is None:
        direction_value = default_direction
    if direction_value is None:
        msg = "A direction is required for each frame record"
        raise ValueError(msg)
    direction = Direction.coerce(cast("Direction | str | int", direction_value))

    sequence = int(cast("int | str", sequence_value)) if sequence_value is not None else None
    return _NormalizedRecord(
        connection_id=_normalise_connection_id(connection_value, default_connection_id),
        direction=direction,
        data=data,
        sequence=sequence,
        gap_before=bool(gap_value),
        input_index=input_index,
    )


def _normalise_request(item: object, *, fallback_connection_id: str | None) -> _NormalizedRequest:
    if isinstance(item, RequestInfo):
        connection_id = item.connection_id
        stream_id = item.stream_id
        method = item.method
        body_replayable = item.body_replayable
        request_id = item.request_id
    elif isinstance(item, Mapping):
        connection_id = str(
            _first(item, "connection_id", "connection", "conn_id", "conn")
            or (fallback_connection_id or DEFAULT_CONNECTION_ID),
        )
        stream_id = int(cast("int | str", _first(item, "stream_id", "stream", "stream_identifier")))
        method_value = _first(item, "method")
        method = str(method_value) if method_value is not None else None
        body_replayable = bool(
            _first(item, "body_replayable", "replayable_body", "body_is_replayable", "body_replayable_by_caller")
            if _first(item, "body_replayable", "replayable_body", "body_is_replayable", "body_replayable_by_caller") is not None
            else True,
        )
        request_id_value = _first(item, "request_id", "id")
        request_id = str(request_id_value) if request_id_value is not None else None
    elif isinstance(item, Sequence) and not isinstance(item, str):
        values = list(cast("Sequence[object]", item))
        if not values:
            msg = "Request sequences cannot be empty"
            raise ValueError(msg)
        stream_id = int(cast("int | str", values[0]))
        method = str(values[1]) if len(values) > 1 and values[1] is not None else None
        body_replayable = bool(values[2]) if len(values) > 2 else True
        connection_id = str(values[3]) if len(values) > 3 else (fallback_connection_id or DEFAULT_CONNECTION_ID)
        request_id = str(values[4]) if len(values) > 4 and values[4] is not None else None
    else:
        connection_id = str(getattr(item, "connection_id", fallback_connection_id or DEFAULT_CONNECTION_ID))
        stream_id = int(cast("int | str", getattr(item, "stream_id")))  # noqa: B009
        method_value = getattr(item, "method", None)
        method = str(method_value) if method_value is not None else None
        body_replayable = bool(getattr(item, "body_replayable", True))
        request_id_value = getattr(item, "request_id", None)
        request_id = str(request_id_value) if request_id_value is not None else None

    if stream_id <= 0:
        msg = f"Request stream_id must be positive, got {stream_id}"
        raise ValueError(msg)
    if method is not None:
        method = method.strip().upper()
    if request_id is None:
        request_id = f"{connection_id}:{stream_id}"

    return _NormalizedRequest(
        connection_id=connection_id,
        stream_id=stream_id,
        method=method,
        body_replayable=body_replayable,
        request_id=request_id,
    )


def _normalise_policy(
    policy: ReplayPolicy | Mapping[str, object] | None,
) -> ReplayPolicy:
    if policy is None:
        return ReplayPolicy()
    if isinstance(policy, ReplayPolicy):
        return policy

    methods_value = _first(policy, "idempotent_methods", "idempotent")
    if isinstance(methods_value, str):
        methods = frozenset({methods_value})
    elif isinstance(methods_value, Iterable):
        methods = frozenset(str(method) for method in methods_value)
    else:
        methods = ReplayPolicy().idempotent_methods

    return ReplayPolicy(
        idempotent_methods=methods,
        retry_unknown_idempotent=bool(_first(policy, "retry_unknown_idempotent", "allow_unknown_idempotent")),
        retry_insufficient_idempotent=bool(
            _first(policy, "retry_insufficient_idempotent", "allow_insufficient_idempotent"),
        ),
        allow_unknown=bool(_first(policy, "allow_unknown", "allow_unknown_outcome")),
        allow_insufficient_evidence=bool(
            _first(policy, "allow_insufficient_evidence", "allow_insufficient"),
        ),
        allow_non_replayable_body=bool(_first(policy, "allow_non_replayable_body")),
    )


def _group_records(
    records: Iterable[object],
    *,
    default_connection_id: str | None,
    default_direction: Direction | str | int | None,
) -> dict[str, list[_NormalizedRecord]]:
    normalised = [
        _normalise_record(
            item,
            default_connection_id=default_connection_id,
            default_direction=default_direction,
            input_index=index,
        )
        for index, item in enumerate(records)
    ]
    if normalised and all(record.sequence is not None for record in normalised):
        normalised.sort(key=lambda record: (cast("int", record.sequence), record.input_index))

    grouped: dict[str, list[_NormalizedRecord]] = {}
    for record in normalised:
        grouped.setdefault(record.connection_id, []).append(record)
    return grouped


def _group_requests(requests: Iterable[object]) -> dict[str, list[_NormalizedRequest]]:
    grouped: dict[str, list[_NormalizedRequest]] = {}
    for item in requests:
        request = _normalise_request(item, fallback_connection_id=None)
        grouped.setdefault(request.connection_id, []).append(request)
    for connection_requests in grouped.values():
        seen: set[int] = set()
        for request in connection_requests:
            if request.stream_id in seen:
                msg = f"Duplicate request metadata for stream {request.stream_id}"
                raise ValueError(msg)
            seen.add(request.stream_id)
    return grouped


def _remap_implicit_connection(
    grouped: dict[str, list[_NormalizedRequest]],
    record_groups: Mapping[str, object],
) -> dict[str, list[_NormalizedRequest]]:
    if len(record_groups) != 1 or len(grouped) != 1 or DEFAULT_CONNECTION_ID not in grouped:
        return grouped
    connection_id = next(iter(record_groups))
    if connection_id == DEFAULT_CONNECTION_ID:
        return grouped
    return {connection_id: grouped[DEFAULT_CONNECTION_ID]}


def _parse_direction(  # noqa: C901, PLR0915
    connection_id: str,
    direction: Direction,
    records: Sequence[_NormalizedRecord],
) -> tuple[list[_ParsedFrame], list[ParseIssue], bool]:
    chunks = [
        _Chunk(
            data=record.data,
            gap_before=record.gap_before,
            input_index=record.input_index,
            order=(record.sequence if record.sequence is not None else record.input_index, record.input_index),
        )
        for record in records
    ]

    segments: list[list[_Chunk]] = []
    current_segment: list[_Chunk] = []
    issues: list[ParseIssue] = []
    capture_complete = True
    for chunk in chunks:
        if chunk.gap_before and current_segment:
            segments.append(current_segment)
            current_segment = []
            capture_complete = False
            issues.append(
                ParseIssue(
                    connection_id=connection_id,
                    direction=direction,
                    byte_offset=0,
                    frame_index=0,
                    message="capture_gap_before_chunk",
                ),
            )
        elif chunk.gap_before:
            capture_complete = False
            issues.append(
                ParseIssue(
                    connection_id=connection_id,
                    direction=direction,
                    byte_offset=0,
                    frame_index=0,
                    message="capture_gap_before_chunk",
                ),
            )
        current_segment.append(chunk)
    if current_segment:
        segments.append(current_segment)

    parsed_frames: list[_ParsedFrame] = []
    frame_index = 0
    byte_offset = 0
    for segment in segments:
        segment_chunks: list[_SegmentChunk] = []
        cursor = 0
        for chunk in segment:
            segment_chunks.append(
                _SegmentChunk(
                    data=chunk.data,
                    start=cursor,
                    end=cursor + len(chunk.data),
                    order=chunk.order,
                ),
            )
            cursor += len(chunk.data)
        buffer = b"".join(chunk.data for chunk in segment)
        segment_cursor = 0
        while segment_cursor < len(buffer):
            remaining = len(buffer) - segment_cursor
            if remaining < 9:
                capture_complete = False
                issues.append(
                    ParseIssue(
                        connection_id=connection_id,
                        direction=direction,
                        byte_offset=byte_offset + segment_cursor,
                        frame_index=frame_index,
                        message="incomplete_frame_header",
                    ),
                )
                break

            header = memoryview(buffer)[segment_cursor:segment_cursor + 9]
            try:
                frame, body_length = Frame.parse_frame_header(header)
            except (HyperframeError, ValueError) as exc:
                capture_complete = False
                issues.append(
                    ParseIssue(
                        connection_id=connection_id,
                        direction=direction,
                        byte_offset=byte_offset + segment_cursor,
                        frame_index=frame_index,
                        message=f"invalid_frame_header:{exc}",
                    ),
                )
                break

            frame_length = 9 + body_length
            if remaining < frame_length:
                capture_complete = False
                issues.append(
                    ParseIssue(
                        connection_id=connection_id,
                        direction=direction,
                        byte_offset=byte_offset + segment_cursor,
                        frame_index=frame_index,
                        message="incomplete_frame_body",
                    ),
                )
                break

            body = memoryview(buffer)[segment_cursor + 9:segment_cursor + frame_length]
            try:
                frame.parse_body(body)
            except (HyperframeError, ValueError) as exc:
                capture_complete = False
                issues.append(
                    ParseIssue(
                        connection_id=connection_id,
                        direction=direction,
                        byte_offset=byte_offset + segment_cursor,
                        frame_index=frame_index,
                        message=f"invalid_frame_body:{exc}",
                    ),
                )
                break

            start_chunk = _chunk_at_offset(segment_chunks, segment_cursor)
            order = (
                start_chunk.order[0],
                start_chunk.order[1],
                segment_cursor - start_chunk.start,
            )
            frame_type_id = frame.type
            evidence = EvidenceRef(
                connection_id=connection_id,
                direction=direction,
                frame_type=_FRAME_NAMES.get(frame_type_id, f"EXTENSION_0x{frame_type_id:X}")
                if frame_type_id is not None
                else type(frame).__name__,
                frame_type_id=frame_type_id,
                stream_id=frame.stream_id,
                frame_index=frame_index,
                byte_offset=byte_offset + segment_cursor,
                frame_length=frame_length,
                role="frame",
            )
            parsed_frames.append(_ParsedFrame(frame=frame, evidence=evidence, order=order))
            frame_index += 1
            segment_cursor += frame_length
        byte_offset += len(buffer)

    return parsed_frames, issues, capture_complete


def _chunk_at_offset(chunks: Sequence[_SegmentChunk], offset: int) -> _SegmentChunk:
    for chunk in chunks:
        if chunk.start <= offset < chunk.end:
            return chunk
    return chunks[-1]


def _connection_from_records(
    connection_id: str,
    records: Sequence[_NormalizedRecord],
    requests: Sequence[_NormalizedRequest],
    policy: ReplayPolicy,
) -> ConnectionAnalysis:
    by_direction: dict[Direction, list[_NormalizedRecord]] = {
        Direction.CLIENT: [],
        Direction.SERVER: [],
    }
    for record in records:
        by_direction[record.direction].append(record)

    parsed_frames: list[_ParsedFrame] = []
    issues: list[ParseIssue] = []
    capture_complete = True
    for direction, directional_records in by_direction.items():
        direction_frames, direction_issues, direction_complete = _parse_direction(
            connection_id,
            direction,
            directional_records,
        )
        parsed_frames.extend(direction_frames)
        issues.extend(direction_issues)
        capture_complete = capture_complete and direction_complete

    builder = _ConnectionBuilder(
        connection_id=connection_id,
        parsed_frames=parsed_frames,
        requests=requests,
        issues=issues,
        capture_complete=capture_complete,
        policy=policy,
    )
    return builder.build(requests)


def analyze_connection_history(  # noqa: PLR0913
    records: Iterable[object],
    requests: Iterable[object] = (),
    *,
    policy: ReplayPolicy | Mapping[str, object] | None = None,
    replay_policy: ReplayPolicy | Mapping[str, object] | None = None,
    connection_id: str | None = None,
    direction: Direction | str | int | None = None,
) -> HistoryAnalysis:
    """
    Analyze raw directional HTTP/2 frames without sending any traffic.

    ``records`` is an iterable of :class:`FrameRecord` objects, mappings, tuples,
    or bare byte chunks.  Bare chunks require ``direction``.  ``requests``
    supplies caller-known request methods and body replayability.  The returned
    object is immutable and JSON-serializable.
    """
    if policy is not None and replay_policy is not None and policy != replay_policy:
        msg = "Pass only one of policy and replay_policy"
        raise ValueError(msg)
    configured_policy = _normalise_policy(replay_policy if replay_policy is not None else policy)

    record_groups = _group_records(
        records,
        default_connection_id=connection_id,
        default_direction=direction,
    )
    request_groups = _group_requests(requests)
    request_groups = _remap_implicit_connection(request_groups, record_groups)

    connection_ids = sorted(set(record_groups) | set(request_groups))
    connections: list[ConnectionAnalysis] = []
    for current_id in connection_ids:
        current_requests = request_groups.get(current_id, [])
        current_records = record_groups.get(current_id, [])
        if not current_requests and current_records:
            current_requests = _derive_requests_from_records(current_id, current_records)
        connections.append(
            _connection_from_records(
                current_id,
                current_records,
                current_requests,
                configured_policy,
            ),
        )

    return HistoryAnalysis(connections=tuple(connections))


def _derive_requests_from_records(
    connection_id: str,
    records: Sequence[_NormalizedRecord],
) -> list[_NormalizedRequest]:
    parsed_frames: list[_ParsedFrame] = []
    for direction, directional_records in (
        (Direction.CLIENT, [record for record in records if record.direction is Direction.CLIENT]),
        (Direction.SERVER, [record for record in records if record.direction is Direction.SERVER]),
    ):
        frames, _, _ = _parse_direction(connection_id, direction, directional_records)
        parsed_frames.extend(frames)

    client_streams = {
        parsed.frame.stream_id
        for parsed in parsed_frames
        if parsed.frame.stream_id
        and parsed.frame.stream_id % 2 == 1
        and (
            isinstance(parsed.frame, (HeadersFrame, DataFrame, RstStreamFrame))
            and (
                isinstance(parsed.frame, RstStreamFrame)
                or parsed.evidence.direction is Direction.CLIENT
                or isinstance(parsed.frame, HeadersFrame)
            )
        )
    }
    return [
        _NormalizedRequest(
            connection_id=connection_id,
            stream_id=stream_id,
            method=None,
            body_replayable=True,
            request_id=f"{connection_id}:{stream_id}",
        )
        for stream_id in sorted(client_streams)
    ]


def analyze_connection(  # noqa: PLR0913
    records: Iterable[object],
    requests: Iterable[object] = (),
    *,
    policy: ReplayPolicy | Mapping[str, object] | None = None,
    replay_policy: ReplayPolicy | Mapping[str, object] | None = None,
    connection_id: str | None = None,
    direction: Direction | str | int | None = None,
) -> ConnectionAnalysis:
    """Analyze exactly one connection and return its connection result."""
    analysis = analyze_connection_history(
        records,
        requests,
        policy=policy,
        replay_policy=replay_policy,
        connection_id=connection_id,
        direction=direction,
    )
    if len(analysis.connections) != 1:
        msg = f"Expected exactly one connection, found {len(analysis.connections)}"
        raise ValueError(msg)
    return analysis.connections[0]


class ConnectionHistoryAnalyzer:
    """A stateless facade for :func:`analyze_connection_history`."""

    def __init__(
        self,
        policy: ReplayPolicy | Mapping[str, object] | None = None,
    ) -> None:
        self.policy = _normalise_policy(policy)

    def analyze(
        self,
        records: Iterable[object],
        requests: Iterable[object] = (),
        *,
        policy: ReplayPolicy | Mapping[str, object] | None = None,
        connection_id: str | None = None,
        direction: Direction | str | int | None = None,
    ) -> HistoryAnalysis:
        """Analyze a fresh history without retaining state between calls."""
        return analyze_connection_history(
            records,
            requests,
            policy=policy if policy is not None else self.policy,
            connection_id=connection_id,
            direction=direction,
        )

    def analyze_history(
        self,
        records: Iterable[object],
        requests: Iterable[object] = (),
        *,
        policy: ReplayPolicy | Mapping[str, object] | None = None,
        connection_id: str | None = None,
        direction: Direction | str | int | None = None,
    ) -> HistoryAnalysis:
        """Alias for :meth:`analyze`."""
        return self.analyze(
            records,
            requests,
            policy=policy,
            connection_id=connection_id,
            direction=direction,
        )


#: Short alias for :func:`analyze_connection_history`.
analyze_history = analyze_connection_history


__all__ = [
    "DEFAULT_CONNECTION_ID",
    "REFUSED_STREAM",
    "ConnectionAnalysis",
    "ConnectionHistoryAnalyzer",
    "Direction",
    "EvidenceRef",
    "FrameChunk",
    "FrameRecord",
    "GoAwayInfo",
    "HistoryAnalysis",
    "ParseIssue",
    "ReplayAssessment",
    "ReplayPolicy",
    "ReplayRisk",
    "RequestAnalysis",
    "RequestInfo",
    "RequestMetadata",
    "RequestOutcome",
    "StreamAnalysis",
    "StreamState",
    "analyze_connection",
    "analyze_connection_history",
    "analyze_history",
]
