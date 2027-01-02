import math
import time

import pytest

from contracts.telemetry_frame import Coordinates
from services.ingress_gateway.filters.kinematics import KinematicFilter
from services.ingress_gateway.filters.replay_guard import ReplayGuard
from services.telemetry_emitter.generator import (
    FlightTrajectoryEmitter,
    WaypointLeg,
    compute_velocity_vector,
    default_pune_patrol_waypoints,
    generate_mock_telemetry,
    interpolate_coordinates,
)


def test_emitter_end_to_end_passes_replay_and_kinematics_over_multiple_loops() -> None:
    emitter = FlightTrajectoryEmitter(
        drone_id="UAV-PATROL-01",
        waypoints=default_pune_patrol_waypoints(),
        leg_duration_sec=10.0,
        step_sec=1.0,
        start_timestamp_ns=1_700_000_000_000_000_000,
    )
    replay = ReplayGuard(window_size=100)
    kinematics = KinematicFilter()

    for idx in range(120):
        frame = emitter.next_frame()
        assert frame.sequence_id == idx
        assert replay.check_replay(frame) is True
        assert kinematics.evaluate_kinematics(frame) is True


def test_antimeridian_interpolation_and_velocity_direction() -> None:
    east = Coordinates(latitude=0.0, longitude=179.9, altitude_msl=100.0)
    west = Coordinates(latitude=0.0, longitude=-179.9, altitude_msl=100.0)

    mid = interpolate_coordinates(east, west, 0.5)
    assert -180.0 <= mid.longitude <= 180.0
    assert abs(abs(mid.longitude) - 180.0) < 1e-6

    vel = compute_velocity_vector(east, mid, 1.0)
    assert vel.x > 0.0

    boundary = Coordinates(latitude=10.0, longitude=180.0, altitude_msl=50.0)
    unchanged = interpolate_coordinates(boundary, boundary, 0.0)
    assert unchanged.longitude == 180.0

    # Extreme finite altitudes must interpolate cleanly without inf overflow
    low_alt = Coordinates(latitude=10.0, longitude=20.0, altitude_msl=-1e308)
    high_alt = Coordinates(latitude=10.0, longitude=20.0, altitude_msl=1e308)
    mid_alt = interpolate_coordinates(low_alt, high_alt, 0.5)
    assert math.isfinite(mid_alt.altitude_msl)


def test_open_route_auto_closes_and_avoids_teleport_or_freeze() -> None:
    point_a = Coordinates(latitude=18.5204, longitude=73.8567, altitude_msl=120.0)
    point_b = Coordinates(latitude=18.5214, longitude=73.8567, altitude_msl=120.0)

    emitter = FlightTrajectoryEmitter(
        drone_id="UAV-OPEN",
        waypoints=[point_a, point_b],
        leg_duration_sec=10.0,
        step_sec=1.0,
        start_timestamp_ns=1_700_000_000_000_000_000,
    )
    kinematics = KinematicFilter()
    for _ in range(30):
        assert kinematics.evaluate_kinematics(emitter.next_frame()) is True

    # Short 1-step open route keeps alternating rather than freezing at point_b
    short_emitter = FlightTrajectoryEmitter(
        drone_id="UAV-1STEP",
        waypoints=[point_a, point_b],
        leg_duration_sec=5.0,
        step_sec=5.0,
        start_timestamp_ns=1_700_000_000_000_000_000,
    )
    lats = [short_emitter.next_frame().position.latitude for _ in range(4)]
    assert lats[0] == pytest.approx(point_a.latitude)
    assert lats[1] == pytest.approx(point_b.latitude)
    assert lats[2] == pytest.approx(point_a.latitude)
    assert lats[3] == pytest.approx(point_b.latitude)


def test_rejects_non_finite_bool_overflow_and_overspeed_inputs() -> None:
    p1 = Coordinates(latitude=18.5204, longitude=73.8567, altitude_msl=100.0)
    p2 = Coordinates(latitude=18.5214, longitude=73.8567, altitude_msl=100.0)

    for bad in (0.0, -1.0, float("nan"), float("inf"), float("-inf"), True, False):
        with pytest.raises((TypeError, ValueError)):
            WaypointLeg(start=p1, end=p2, duration_sec=bad)
        with pytest.raises((TypeError, ValueError)):
            compute_velocity_vector(p1, p2, bad)
        with pytest.raises((TypeError, ValueError)):
            FlightTrajectoryEmitter(drone_id="D1", waypoints=[p1, p2], step_sec=bad)

    for bad_frac in (float("nan"), float("inf"), float("-inf"), True, False):
        with pytest.raises((TypeError, ValueError)):
            interpolate_coordinates(p1, p2, bad_frac)

    with pytest.raises(ValueError):
        compute_velocity_vector(p1, p2, 1e-320)
    with pytest.raises(ValueError):
        FlightTrajectoryEmitter(drone_id="D1", waypoints=[p1, p2], step_sec=1e-10)
    with pytest.raises(ValueError):
        FlightTrajectoryEmitter(drone_id="D1", waypoints=[p1, p2], step_sec=1e300)
    with pytest.raises(ValueError):
        FlightTrajectoryEmitter(drone_id="   ", waypoints=[p1, p2])
    with pytest.raises(ValueError):
        FlightTrajectoryEmitter(drone_id="D1", waypoints=[p1, p2], start_timestamp_ns=0)

    # 500m over 10s = 50 m/s exceeds default 35 m/s kinematic cap
    far = Coordinates(latitude=18.5254, longitude=73.8567, altitude_msl=100.0)
    with pytest.raises(ValueError):
        FlightTrajectoryEmitter(drone_id="FAST", waypoints=[p1, far], leg_duration_sec=10.0)

    # Rounding guard: 10s leg with 7s step uses ceil -> 2 steps (14s) so speed stays safe
    e_round = FlightTrajectoryEmitter(
        drone_id="ROUND",
        waypoints=[p1, p2],
        leg_duration_sec=10.0,
        step_sec=7.0,
        start_timestamp_ns=1_700_000_000_000_000_000,
    )
    assert e_round.steps_per_leg == 2


def test_waypoint_mutation_isolation_and_o1_mock_telemetry() -> None:
    p1 = Coordinates(latitude=18.5204, longitude=73.8567, altitude_msl=120.0)
    p2 = Coordinates(latitude=18.5210, longitude=73.8567, altitude_msl=125.0)
    emitter = FlightTrajectoryEmitter(
        drone_id="IMMUTABLE",
        waypoints=[p1, p2],
        start_timestamp_ns=1_700_000_000_000_000_000,
    )
    p1.latitude = 80.0
    frame0 = emitter.next_frame()
    assert frame0.position.latitude == pytest.approx(18.5204)

    for bad_seq in (-1, -5, True, False, 1.5, None):
        with pytest.raises(ValueError):
            generate_mock_telemetry("D1", bad_seq)  # type: ignore[arg-type]

    start = time.perf_counter()
    far_frame = generate_mock_telemetry("UAV-O1", 2**62)
    elapsed = time.perf_counter() - start
    assert elapsed < 0.1
    assert far_frame.sequence_id == 2**62
    assert far_frame.timestamp_utc_ns > 0
    assert math.isfinite(far_frame.position.latitude)

    kf = KinematicFilter()
    rg = ReplayGuard()
    for seq in range(12):
        f = generate_mock_telemetry("UAV-SEQ", seq)
        assert rg.check_replay(f) is True
        assert kf.evaluate_kinematics(f) is True
