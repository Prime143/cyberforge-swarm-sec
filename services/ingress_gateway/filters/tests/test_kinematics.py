import time

import pytest

from contracts.telemetry_frame import Coordinates, TelemetryFrame, Vector3D
from services.ingress_gateway.filters.kinematics import KinematicFilter


def _make_frame(
    drone_id: str = "DRONE-01",
    sequence_id: int = 1,
    ts_ns: int = 1_700_000_000_000_000_000,
    lat: float = 18.5204,
    lon: float = 73.8567,
    alt: float = 560.0,
    vx: float = 0.0,
    vy: float = 5.0,
    vz: float = 0.0,
) -> TelemetryFrame:
    return TelemetryFrame(
        drone_id=drone_id,
        sequence_id=sequence_id,
        timestamp_utc_ns=ts_ns,
        position=Coordinates(latitude=lat, longitude=lon, altitude_msl=alt),
        velocity=Vector3D(x=vx, y=vy, z=vz),
        signature="00" * 64,
    )


def test_accepts_realistic_flight_and_100hz_gps_jitter() -> None:
    kf = KinematicFilter(max_velocity_mps=35.0, max_descent_mps=8.0, gps_noise_margin_m=2.0)

    t0 = 1_700_000_000_000_000_000
    assert kf.evaluate_kinematics(_make_frame(sequence_id=1, ts_ns=t0, lat=18.5204)) is True
    # Move ~11.1 meters North over 1 second (11.1 m/s < 35 m/s)
    assert (
        kf.evaluate_kinematics(
            _make_frame(sequence_id=2, ts_ns=t0 + 1_000_000_000, lat=18.5205)
        )
        is True
    )
    # Normal 100 Hz update (10 ms) with tiny ~0.5m GPS noise
    assert (
        kf.evaluate_kinematics(
            _make_frame(sequence_id=3, ts_ns=t0 + 1_010_000_000, lat=18.5205045)
        )
        is True
    )


def test_blocks_plus_0005_deg_gps_spoof_and_prevents_cache_poisoning() -> None:
    kf = KinematicFilter(max_velocity_mps=35.0, max_descent_mps=8.0, gps_noise_margin_m=2.0)
    t0 = 1_700_000_000_000_000_000

    assert kf.evaluate_kinematics(_make_frame(sequence_id=1, ts_ns=t0, lat=18.5204)) is True

    # +0.005 deg latitude teleport (~556.6 m in 1 second) must fail closed
    spoofed = _make_frame(sequence_id=2, ts_ns=t0 + 1_000_000_000, lat=18.5254)
    assert kf.evaluate_kinematics(spoofed) is False

    # Real packet 2 seconds after t0 moving ~22m from ORIGINAL t0 position must still pass
    real_followup = _make_frame(sequence_id=3, ts_ns=t0 + 2_000_000_000, lat=18.5206)
    assert kf.evaluate_kinematics(real_followup) is True


def test_blocks_excessive_descent_reported_overspeed_and_bad_clocks() -> None:
    kf = KinematicFilter(max_velocity_mps=35.0, max_descent_mps=8.0, gps_noise_margin_m=1.0)
    t0 = 1_700_000_000_000_000_000

    # Overspeed reported on packet #1 rejected immediately
    assert kf.evaluate_kinematics(_make_frame(drone_id="FAST", vx=40.0)) is False
    # Excess downward velocity rejected immediately
    assert kf.evaluate_kinematics(_make_frame(drone_id="DROP", vz=-12.0)) is False

    # Valid baseline
    assert kf.evaluate_kinematics(_make_frame(ts_ns=t0, alt=150.0)) is True
    # Zero or backwards clock delta rejected
    assert kf.evaluate_kinematics(_make_frame(ts_ns=t0, alt=150.0)) is False
    assert kf.evaluate_kinematics(_make_frame(ts_ns=t0 - 1_000_000, alt=150.0)) is False
    # Falling 25 m in 1 second (> 8 m/s + 1m margin = 9m) rejected
    assert kf.evaluate_kinematics(_make_frame(ts_ns=t0 + 1_000_000_000, alt=125.0)) is False


def test_fail_closed_on_nan_inf_blank_id_and_caps_memory() -> None:
    kf = KinematicFilter(max_tracked_drones=2)

    nan_frame = TelemetryFrame.model_construct(
        drone_id="NAN-1",
        sequence_id=1,
        timestamp_utc_ns=1_700_000_000_000_000_000,
        position=Coordinates.model_construct(
            latitude=float("nan"), longitude=73.8567, altitude_msl=560.0
        ),
        velocity=Vector3D(x=0.0, y=0.0, z=0.0),
        signature="00" * 64,
    )
    assert kf.evaluate_kinematics(nan_frame) is False
    assert kf.evaluate_kinematics(_make_frame(drone_id="   ")) is False
    assert kf.evaluate_kinematics("bad") is False  # type: ignore[arg-type]

    assert kf.evaluate_kinematics(_make_frame(drone_id="D1")) is True
    assert kf.evaluate_kinematics(_make_frame(drone_id="D2")) is True
    assert kf.evaluate_kinematics(_make_frame(drone_id="D3")) is True
    assert len(kf._drones) == 2

    with pytest.raises(ValueError):
        KinematicFilter(max_velocity_mps=0.0)


def test_microbenchmark_under_half_millisecond_per_frame() -> None:
    kf = KinematicFilter()
    t0 = 1_700_000_000_000_000_000
    # 50 Hz realistic flight (~10 m/s north: 0.2m per step => ~0.0000018 deg/step)
    frames = [
        _make_frame(
            sequence_id=i,
            ts_ns=t0 + (i * 20_000_000),
            lat=18.5204 + (i * 0.0000018),
            vy=10.0,
        )
        for i in range(2_000)
    ]

    start_ns = time.perf_counter_ns()
    for frame in frames:
        assert kf.evaluate_kinematics(frame) is True
    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
    assert (elapsed_ms / len(frames)) < 0.5


def test_blocks_microtick_creep_giant_timestamps_and_malformed_inputs() -> None:
    kf = KinematicFilter(max_velocity_mps=35.0, max_descent_mps=8.0, gps_noise_margin_m=2.0)
    t0 = 1_700_000_000_000_000_000

    # H5 regression: 1ns steps moving 1.5m/frame must not accumulate free noise margin
    assert kf.evaluate_kinematics(_make_frame(drone_id="CREEP", ts_ns=t0, lat=18.5204)) is True
    dlat_1_5m = 1.5 / 111_320.0
    assert (
        kf.evaluate_kinematics(
            _make_frame(drone_id="CREEP", ts_ns=t0 + 1, lat=18.5204 + dlat_1_5m)
        )
        is True
    )
    assert (
        kf.evaluate_kinematics(
            _make_frame(drone_id="CREEP", ts_ns=t0 + 2, lat=18.5204 + (2.0 * dlat_1_5m))
        )
        is False
    )

    # Antimeridian crossing (~22m valid step vs ~100km spoof)
    assert kf.evaluate_kinematics(_make_frame(drone_id="IDL", ts_ns=t0, lon=179.9999)) is True
    assert (
        kf.evaluate_kinematics(
            _make_frame(drone_id="IDL", ts_ns=t0 + 1_000_000_000, lon=-179.9999)
        )
        is True
    )
    assert (
        kf.evaluate_kinematics(
            _make_frame(drone_id="IDL", ts_ns=t0 + 2_000_000_000, lon=-179.0)
        )
        is False
    )

    # Giant / future-overflow timestamps & malformed construct fields fail closed
    assert kf.evaluate_kinematics(_make_frame(drone_id="BIG", ts_ns=10**318)) is False
    assert kf.evaluate_kinematics(_make_frame(drone_id="FUTURE", ts_ns=5_000_000_000_000_000_000)) is False

    bad_bool_lat = TelemetryFrame.model_construct(
        drone_id="BOOL-1",
        sequence_id=1,
        timestamp_utc_ns=t0,
        position=Coordinates.model_construct(latitude=True, longitude=73.8, altitude_msl=100.0),
        velocity=Vector3D(x=0.0, y=0.0, z=0.0),
        signature="00" * 64,
    )
    bad_none_id = TelemetryFrame.model_construct(
        drone_id=None,
        sequence_id=1,
        timestamp_utc_ns=t0,
        position=Coordinates(latitude=18.5, longitude=73.8, altitude_msl=100.0),
        velocity=Vector3D(x=0.0, y=0.0, z=0.0),
        signature="00" * 64,
    )
    assert kf.evaluate_kinematics(bad_bool_lat) is False
    assert kf.evaluate_kinematics(bad_none_id) is False
    assert kf.evaluate_kinematics(_make_frame(drone_id="X" * 65, ts_ns=t0)) is False

    with pytest.raises(ValueError):
        KinematicFilter(max_velocity_mps=True)
    with pytest.raises(ValueError):
        KinematicFilter(gps_noise_margin_m=False)
    with pytest.raises(ValueError):
        KinematicFilter(max_tracked_drones=True)

    # Massive integer fields (int >= 10**309) must fail closed without OverflowError
    huge_alt = TelemetryFrame.model_construct(
        drone_id="HUGE-ALT",
        sequence_id=1,
        timestamp_utc_ns=t0,
        position=Coordinates.model_construct(latitude=18.5, longitude=73.8, altitude_msl=10**400),
        velocity=Vector3D(x=0.0, y=0.0, z=0.0),
        signature="00" * 64,
    )
    huge_vel = TelemetryFrame.model_construct(
        drone_id="HUGE-VEL",
        sequence_id=1,
        timestamp_utc_ns=t0,
        position=Coordinates(latitude=18.5, longitude=73.8, altitude_msl=100.0),
        velocity=Vector3D.model_construct(x=10**400, y=0.0, z=0.0),
        signature="00" * 64,
    )
    assert kf.evaluate_kinematics(huge_alt) is False
    assert kf.evaluate_kinematics(huge_vel) is False

    # Rejected packet must not refresh LRU position ahead of active drones
    lru_kf = KinematicFilter(max_tracked_drones=2)
    assert lru_kf.evaluate_kinematics(_make_frame(drone_id="D-OLD", ts_ns=t0)) is True
    assert lru_kf.evaluate_kinematics(_make_frame(drone_id="D-ACT", ts_ns=t0)) is True
    assert lru_kf.evaluate_kinematics(_make_frame(drone_id="D-OLD", ts_ns=t0, lat=19.0)) is False
    assert lru_kf.evaluate_kinematics(_make_frame(drone_id="D-NEW", ts_ns=t0)) is True
    assert "D-ACT" in lru_kf._drones and "D-NEW" in lru_kf._drones

