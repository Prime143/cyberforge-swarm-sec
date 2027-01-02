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


def test_blocks_out_of_order_arrival_eviction_replay_attack() -> None:
    guard = ReplayGuard(window_size=4)
    for seq in (10, 9, 8, 7, 11):
        assert guard.check_replay(_make_frame(sequence_id=seq)) is True
    for replay_seq in (10, 9, 8, 7):
        assert guard.check_replay(_make_frame(sequence_id=replay_seq)) is False

    large_guard = ReplayGuard(window_size=100)
    assert large_guard.check_replay(_make_frame(sequence_id=100)) is True
    for seq in range(99, 1, -1):
        assert large_guard.check_replay(_make_frame(sequence_id=seq)) is True
    assert large_guard.check_replay(_make_frame(sequence_id=101)) is True
    assert large_guard.check_replay(_make_frame(sequence_id=102)) is True
    for replay_seq in range(100, 2, -1):
        assert large_guard.check_replay(_make_frame(sequence_id=replay_seq)) is False


def test_hardened_inputs_constructor_bool_and_lru_immutability() -> None:
    with pytest.raises(ValueError):
        ReplayGuard(window_size=True)
    with pytest.raises(ValueError):
        ReplayGuard(window_size=3.5)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        ReplayGuard(max_tracked_drones=True)

    guard = ReplayGuard(window_size=3, max_tracked_drones=2)
    bad_none = TelemetryFrame.model_construct(
        drone_id=None,
        sequence_id=1,
        timestamp_utc_ns=1_700_000_000_000_000_000,
        position=Coordinates(latitude=18.5, longitude=73.8, altitude_msl=100.0),
        velocity=Vector3D(x=0.0, y=0.0, z=0.0),
        signature="00" * 64,
    )
    bad_bool_seq = TelemetryFrame.model_construct(
        drone_id="DRONE-01",
        sequence_id=True,
        timestamp_utc_ns=1_700_000_000_000_000_000,
        position=Coordinates(latitude=18.5, longitude=73.8, altitude_msl=100.0),
        velocity=Vector3D(x=0.0, y=0.0, z=0.0),
        signature="00" * 64,
    )
    bad_neg_seq = TelemetryFrame.model_construct(
        drone_id="DRONE-01",
        sequence_id=-1,
        timestamp_utc_ns=1_700_000_000_000_000_000,
        position=Coordinates(latitude=18.5, longitude=73.8, altitude_msl=100.0),
        velocity=Vector3D(x=0.0, y=0.0, z=0.0),
        signature="00" * 64,
    )
    assert guard.check_replay(bad_none) is False
    assert guard.check_replay(bad_bool_seq) is False
    assert guard.check_replay(bad_neg_seq) is False
    assert guard.check_replay(_make_frame(drone_id="D" * 65, sequence_id=1)) is False

    # Rejected replay must not refresh LRU position of D-OLD ahead of D-ACTIVE
    assert guard.check_replay(_make_frame(drone_id="D-OLD", sequence_id=1)) is True
    assert guard.check_replay(_make_frame(drone_id="D-ACTIVE", sequence_id=1)) is True
    assert guard.check_replay(_make_frame(drone_id="D-OLD", sequence_id=1)) is False
    assert guard.check_replay(_make_frame(drone_id="D-NEW", sequence_id=1)) is True
    assert "D-ACTIVE" in guard._drones and "D-NEW" in guard._drones

