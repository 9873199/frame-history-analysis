from __future__ import annotations

# ruff: noqa: D100, D103, S101
import json

import pytest

from hyperframe.frame import (
    DataFrame,
    GoAwayFrame,
    HeadersFrame,
    PushPromiseFrame,
    RstStreamFrame,
)
from hyperframe.history import (
    ConnectionHistoryAnalyzer,
    Direction,
    FrameRecord,
    ReplayPolicy,
    ReplayRisk,
    RequestInfo,
    RequestOutcome,
    StreamState,
    analyze_connection_history,
)


def wire(frame: HeadersFrame | DataFrame | RstStreamFrame | GoAwayFrame | PushPromiseFrame) -> bytes:
    return frame.serialize()


def record(
    direction: Direction | str,
    frame_or_bytes: object,
    *,
    connection_id: str = "conn",
    sequence: int | None = None,
    gap_before: bool = False,
) -> FrameRecord:
    if isinstance(frame_or_bytes, bytes):
        raw = frame_or_bytes
    else:
        raw = wire(frame_or_bytes)  # type: ignore[arg-type]
    return FrameRecord(
        direction=direction,
        data=raw,
        connection_id=connection_id,
        sequence=sequence,
        gap_before=gap_before,
    )


def request_headers(stream_id: int = 1, *, end_stream: bool = True) -> bytes:
    flags = ["END_HEADERS"]
    if end_stream:
        flags.append("END_STREAM")
    return wire(HeadersFrame(stream_id, data=b"\x82", flags=flags))


def response_headers(stream_id: int = 1, *, end_stream: bool = True) -> bytes:
    flags = ["END_HEADERS"]
    if end_stream:
        flags.append("END_STREAM")
    return wire(HeadersFrame(stream_id, data=b"\x88", flags=flags))


def request(
    stream_id: int = 1,
    *,
    method: str = "POST",
    body_replayable: bool = True,
    connection_id: str = "conn",
) -> RequestInfo:
    return RequestInfo(
        stream_id=stream_id,
        method=method,
        body_replayable=body_replayable,
        connection_id=connection_id,
    )


def outcome(
    records: list[FrameRecord],
    requests: list[RequestInfo],
    **kwargs: object,
) -> tuple[RequestOutcome, bool]:
    analysis = analyze_connection_history(records, requests, **kwargs)  # type: ignore[arg-type]
    assert len(analysis.requests) == len(requests)
    return analysis.requests[0].outcome, analysis.requests[0].replay.allowed


def test_reconstructs_request_and_response_state_table() -> None:
    records = [
        record("client", request_headers(end_stream=False)),
        record("client", DataFrame(1, data=b"body", flags=["END_STREAM"])),
        record("server", response_headers()),
    ]

    analysis = analyze_connection_history(records, [request(1, method="PUT")])
    result = analysis.requests[0]
    stream = analysis.connections[0].streams[0]

    expected = {
        "outcome": RequestOutcome.RESPONSE_RECEIVED,
        "state": StreamState.CLOSED,
        "client_end": True,
        "server_end": True,
        "replay": False,
    }
    assert result.outcome is expected["outcome"]
    assert result.stream_state is expected["state"]
    assert stream.client_end_stream is expected["client_end"]
    assert stream.server_end_stream is expected["server_end"]
    assert result.replay.allowed is expected["replay"]
    assert [item.frame_type for item in result.evidence] == ["HEADERS", "HEADERS"]
    assert result.evidence[1].role == "response_headers"


def test_goaway_only_constrains_peer_initiated_streams() -> None:
    records = [
        record("client", request_headers(3)),
        record("client", GoAwayFrame(last_stream_id=0)),
        record("server", GoAwayFrame(last_stream_id=1)),
    ]
    result, replay_allowed = outcome(records, [request(3)])

    assert result is RequestOutcome.NOT_PROCESSED
    assert replay_allowed is True


def test_client_goaway_does_not_prove_client_request_was_not_processed() -> None:
    records = [
        record("client", request_headers(3)),
        record("client", GoAwayFrame(last_stream_id=0)),
    ]
    result, _ = outcome(records, [request(3)])

    assert result is RequestOutcome.UNKNOWN


def test_goaway_boundary_tightening_uses_the_lowest_final_boundary() -> None:
    records = [
        record("client", request_headers(5)),
        record("server", GoAwayFrame(last_stream_id=7)),
        record("server", GoAwayFrame(last_stream_id=3)),
    ]
    result, _ = outcome(records, [request(5)])

    assert result is RequestOutcome.NOT_PROCESSED


def test_goaway_boundary_increase_preserves_uncertainty_for_ambiguous_stream() -> None:
    records = [
        record("client", request_headers(5)),
        record("server", GoAwayFrame(last_stream_id=3)),
        record("server", GoAwayFrame(last_stream_id=7)),
    ]
    result, _ = outcome(records, [request(5)])

    assert result is RequestOutcome.INSUFFICIENT_EVIDENCE


def test_goaway_boundary_increase_still_excludes_streams_above_every_boundary() -> None:
    records = [
        record("client", request_headers(9)),
        record("server", GoAwayFrame(last_stream_id=3)),
        record("server", GoAwayFrame(last_stream_id=7)),
    ]
    result, _ = outcome(records, [request(9)])

    assert result is RequestOutcome.NOT_PROCESSED


def test_goaway_boundary_increase_still_includes_streams_below_every_boundary() -> None:
    records = [
        record("client", request_headers(1)),
        record("server", GoAwayFrame(last_stream_id=3)),
        record("server", GoAwayFrame(last_stream_id=7)),
    ]
    result, _ = outcome(records, [request(1)])

    assert result is RequestOutcome.UNKNOWN


def test_response_after_goaway_exclusion_is_contradictory() -> None:
    records = [
        record("client", request_headers(3)),
        record("server", GoAwayFrame(last_stream_id=1)),
        record("server", response_headers(3)),
    ]
    result, _ = outcome(records, [request(3)])

    assert result is RequestOutcome.INSUFFICIENT_EVIDENCE


def test_rst_after_response_is_a_response() -> None:
    records = [
        record("client", request_headers(1)),
        record("server", response_headers(1, end_stream=False)),
        record("server", RstStreamFrame(1, error_code=8)),
    ]
    result, _ = outcome(records, [request(1)])

    assert result is RequestOutcome.RESPONSE_RECEIVED


def test_rst_before_response_is_contradictory_and_insufficient() -> None:
    records = [
        record("client", request_headers(1)),
        record("server", RstStreamFrame(1, error_code=8)),
        record("server", response_headers(1)),
    ]
    result, _ = outcome(records, [request(1)])

    assert result is RequestOutcome.INSUFFICIENT_EVIDENCE


def test_refused_stream_is_definitively_not_processed() -> None:
    records = [
        record("client", request_headers(1)),
        record("server", RstStreamFrame(1, error_code=0x7)),
    ]
    result, _ = outcome(records, [request(1)])

    assert result is RequestOutcome.NOT_PROCESSED


def test_cancel_without_response_is_unknown_not_processed() -> None:
    records = [
        record("client", request_headers(1)),
        record("server", RstStreamFrame(1, error_code=0x8)),
    ]
    result, _ = outcome(records, [request(1)])

    assert result is RequestOutcome.UNKNOWN


def test_missing_request_frame_does_not_erase_captured_response() -> None:
    records = [record("server", response_headers(1))]
    analysis = analyze_connection_history(records, [request(1)])
    result = analysis.requests[0]

    assert result.outcome is RequestOutcome.RESPONSE_RECEIVED
    assert "missing_request_headers" in result.warnings


def test_incomplete_frame_keeps_unresolved_request_uncertain() -> None:
    records = [record("client", request_headers(1) + b"\x00")]
    analysis = analyze_connection_history(records, [request(1)])

    assert analysis.connections[0].capture_complete is False
    assert analysis.requests[0].outcome is RequestOutcome.INSUFFICIENT_EVIDENCE
    assert analysis.connections[0].issues[0].message == "incomplete_frame_header"


def test_explicit_capture_gap_keeps_unresolved_request_uncertain() -> None:
    records = [
        record("client", request_headers(1)),
        record("server", b"", gap_before=True),
    ]
    analysis = analyze_connection_history(records, [request(1)])

    assert analysis.connections[0].capture_complete is False
    assert analysis.requests[0].outcome is RequestOutcome.INSUFFICIENT_EVIDENCE


def test_server_push_does_not_count_as_request_response() -> None:
    records = [
        record("client", request_headers(1, end_stream=False)),
        record(
            "server",
            PushPromiseFrame(1, promised_stream_id=2, data=b"push", flags=["END_HEADERS"]),
        ),
        record("server", HeadersFrame(2, data=b"\x88", flags=["END_HEADERS", "END_STREAM"])),
    ]
    analysis = analyze_connection_history(
        records,
        [request(1), request(2, connection_id="conn")],
    )
    by_stream = {item.stream_id: item for item in analysis.requests}

    assert by_stream[1].outcome is RequestOutcome.UNKNOWN
    assert by_stream[2].outcome is RequestOutcome.INSUFFICIENT_EVIDENCE
    assert by_stream[2].replay.allowed is False


def test_connections_are_isolated_by_identity() -> None:
    records = [
        record("client", request_headers(1), connection_id="a"),
        record("client", request_headers(1), connection_id="b"),
        record("server", GoAwayFrame(last_stream_id=0), connection_id="b"),
    ]
    analysis = analyze_connection_history(
        records,
        [
            request(1, connection_id="a"),
            request(1, connection_id="b"),
        ],
    )

    assert analysis.connection("a") is not None
    assert analysis.connection("a").requests[0].outcome is RequestOutcome.UNKNOWN  # type: ignore[union-attr]
    assert analysis.connection("b").requests[0].outcome is RequestOutcome.NOT_PROCESSED  # type: ignore[union-attr]


def test_reopening_a_closed_stream_is_contradictory() -> None:
    records = [
        record("client", request_headers(1)),
        record("client", request_headers(1)),
    ]
    result, _ = outcome(records, [request(1)])

    assert result is RequestOutcome.INSUFFICIENT_EVIDENCE


def test_replay_policy_is_separate_from_outcome() -> None:
    unknown_records = [record("client", request_headers(1))]
    default = analyze_connection_history(
        unknown_records,
        [request(1, method="PUT")],
    ).requests[0]
    assert default.outcome is RequestOutcome.UNKNOWN
    assert default.replay.allowed is False

    policy = ReplayPolicy(idempotent_methods=frozenset({"PUT"}), retry_unknown_idempotent=True)
    permitted = analyze_connection_history(
        unknown_records,
        [request(1, method="PUT")],
        policy=policy,
    ).requests[0]
    assert permitted.outcome is RequestOutcome.UNKNOWN
    assert permitted.replay.allowed is True
    assert permitted.replay.risk is ReplayRisk.DUPLICATE_EFFECT


def test_non_replayable_body_is_never_automatically_allowed() -> None:
    records = [
        record("client", request_headers(1)),
        record("server", GoAwayFrame(last_stream_id=0)),
    ]
    result = analyze_connection_history(
        records,
        [request(1, method="PUT", body_replayable=False)],
        policy=ReplayPolicy(idempotent_methods=frozenset({"PUT"}), allow_unknown=True),
    ).requests[0]

    assert result.outcome is RequestOutcome.NOT_PROCESSED
    assert result.replay.allowed is False
    assert result.replay.reason == "body_not_replayable"


def test_response_is_not_replayed_even_for_idempotent_method() -> None:
    records = [
        record("client", request_headers(1)),
        record("server", response_headers(1)),
    ]
    result = analyze_connection_history(
        records,
        [request(1, method="GET")],
        policy=ReplayPolicy(idempotent_methods=frozenset({"GET"}), retry_unknown_idempotent=True),
    ).requests[0]

    assert result.outcome is RequestOutcome.RESPONSE_RECEIVED
    assert result.replay.allowed is False


def test_chunking_and_object_cache_do_not_change_the_verdict() -> None:
    request_bytes = request_headers(1)
    response_bytes = response_headers(1)
    split_request = [
        FrameRecord("client", request_bytes[:3], connection_id="conn"),
        FrameRecord("client", request_bytes[3:], connection_id="conn"),
    ]
    cached_response = record("server", response_bytes)
    chunked_records = [*split_request, cached_response]

    analyzer = ConnectionHistoryAnalyzer()
    first = analyzer.analyze(chunked_records, [request(1)])
    second = analyzer.analyze(chunked_records, [request(1)])

    assert first.to_dict() == second.to_dict()
    assert first.requests[0].outcome is RequestOutcome.RESPONSE_RECEIVED
    assert first.requests[0].evidence[0].frame_index == 0
    assert first.requests[0].evidence[0].byte_offset == 0

    sequential = [
        record("client", request_bytes, sequence=10),
        record("server", response_bytes, sequence=20),
    ]
    split_sequential = [
        record("client", request_bytes[:4], sequence=10),
        record("client", request_bytes[4:], sequence=15),
        record("server", response_bytes, sequence=20),
    ]
    assert analyzer.analyze(sequential, [request(1)]).to_dict() == analyzer.analyze(
        split_sequential,
        [request(1)],
    ).to_dict()


def test_json_serialization_is_stable_and_contains_evidence() -> None:
    records = [
        record("client", request_headers(1)),
        record("server", GoAwayFrame(last_stream_id=0)),
    ]
    analysis = analyze_connection_history(records, [request(1)])
    payload = json.loads(analysis.to_json())
    request_payload = payload["connections"][0]["requests"][0]

    assert request_payload["outcome"] == "not_processed"
    assert request_payload["evidence"][0]["frame_type"] == "GOAWAY"
    assert request_payload["evidence"][0]["direction"] == "server"
    assert request_payload["evidence"][0]["frame_index"] == 0
    assert listing(analysis) == listing(analyze_connection_history(records, [request(1)]))


def listing(analysis: object) -> str:
    return json.dumps(analysis.to_dict(), sort_keys=True)  # type: ignore[attr-defined]


def test_duplicate_request_metadata_is_rejected() -> None:
    with pytest.raises(ValueError, match="Duplicate request metadata"):
        analyze_connection_history([], [request(1), request(1)])


def test_invalid_direction_is_rejected() -> None:
    with pytest.raises(ValueError, match="Unknown HTTP/2 direction"):
        analyze_connection_history([FrameRecord("sideways", b"")])


def test_dict_input_and_derived_requests() -> None:
    analysis = analyze_connection_history(
        [
            {
                "connection_id": "dict-conn",
                "direction": "client",
                "data": request_headers(1),
            },
            {
                "connection_id": "dict-conn",
                "direction": "server",
                "data": response_headers(1),
            },
        ],
    )

    assert analysis.requests[0].stream_id == 1
    assert analysis.requests[0].outcome is RequestOutcome.RESPONSE_RECEIVED
