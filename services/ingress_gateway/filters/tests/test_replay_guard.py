import time

import pytest

from contracts.telemetry_frame import Coordinates, TelemetryFrame, Vector3D
from services.ingress_gateway.filters.replay_guard import ReplayGuard


def _make_frame(drone_id: str = "DRONE-01", sequence_id: int = 1) -> TelemetryFrame:
    return TelemetryFrame(
        drone_id=drone_id,
        sequence_id=sequence_id,
        timestamp_utc_ns=1_700_000_000_000_000_000,
        position=Coordinates(latitude=18.5204, longitude=73.8567, altitude_msl=560.0),
        velocity=Vector3D(x=1.0, y=0.5, z=0.0),
        signature="00" * 64,
    )


def test_accepts_sequential_and_bounded_out_of_order_frames() -> None:
    guard = ReplayGuard(window_size=5)

    assert guard.check_replay(_make_frame(sequence_id=10)) is True
    assert guard.check_replay(_make_frame(sequence_id=12)) is True
    # Packet 11 arrived late over UDP, still inside [12 - 5 + 1, 12] = [8, 12]
    assert guard.check_replay(_make_frame(sequence_id=11)) is True
    # Duplicate 11 must now fail
    assert guard.check_replay(_make_frame(sequence_id=11)) is False


def test_drops_duplicate_and_stale_replay_packets() -> None:
    guard = ReplayGuard(window_size=3)

    for seq in (1, 2, 3, 4, 5):
        assert guard.check_replay(_make_frame(sequence_id=seq)) is True

    # Exact duplicate inside window
    assert guard.check_replay(_make_frame(sequence_id=4)) is False
    # Stale packet behind floor (highest=5, floor=5-3=2)
    assert guard.check_replay(_make_frame(sequence_id=2)) is False
    assert guard.check_replay(_make_frame(sequence_id=0)) is False


def test_isolates_sequences_per_drone_id() -> None:
    guard = ReplayGuard(window_size=5)

    assert guard.check_replay(_make_frame(drone_id="DRONE-A", sequence_id=1)) is True
    assert guard.check_replay(_make_frame(drone_id="DRONE-B", sequence_id=1)) is True
    assert guard.check_replay(_make_frame(drone_id="DRONE-A", sequence_id=1)) is False


def test_fail_closed_on_invalid_inputs_and_caps_memory() -> None:
    guard = ReplayGuard(window_size=3, max_tracked_drones=2)

    assert guard.check_replay(_make_frame(drone_id="   ", sequence_id=1)) is False
    assert guard.check_replay("not-a-frame") is False  # type: ignore[arg-type]

    assert guard.check_replay(_make_frame(drone_id="D1", sequence_id=1)) is True
    assert guard.check_replay(_make_frame(drone_id="D2", sequence_id=1)) is True
    assert guard.check_replay(_make_frame(drone_id="D3", sequence_id=1)) is True
    assert len(guard._drones) == 2

    with pytest.raises(ValueError):
        ReplayGuard(window_size=0)


def test_microbenchmark_under_half_millisecond_per_frame() -> None:
    guard = ReplayGuard(window_size=100)
    frames = [_make_frame(sequence_id=i) for i in range(2_000)]

    start_ns = time.perf_counter_ns()
    for frame in frames:
        assert guard.check_replay(frame) is True
    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
    per_frame_ms = elapsed_ms / len(frames)

    assert per_frame_ms < 0.5
