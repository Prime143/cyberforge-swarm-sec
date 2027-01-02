import json
import math
import socket
import time

import pytest
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from contracts.telemetry_frame import Coordinates, TelemetryFrame, Vector3D
from services.ingress_gateway.filters.kinematics import KinematicFilter
from services.ingress_gateway.filters.replay_guard import ReplayGuard
from services.telemetry_emitter.generator import (
    FlightTrajectoryEmitter,
    TelemetryUdpSender,
    WaypointLeg,
    canonical_frame_payload,
    compute_velocity_vector,
    default_pune_patrol_waypoints,
    generate_mock_telemetry,
    interpolate_coordinates,
    sign_telemetry_frame,
    to_mavlink_payload_dict,
)


def test_emitter_end_to_end_passes_crypto_replay_and_kinematics() -> None:
    seed = SigningKey.generate()
    emitter = FlightTrajectoryEmitter(
        drone_id="UAV-PATROL-01",
        waypoints=default_pune_patrol_waypoints(),
        leg_duration_sec=10.0,
        step_sec=1.0,
        start_timestamp_ns=1_700_000_000_000_000_000,
        signing_key=seed,
    )
    verify_key = VerifyKey(bytes.fromhex(emitter.public_key_hex))
    replay = ReplayGuard(window_size=100)
    kinematics = KinematicFilter()

    for idx in range(120):
        frame = emitter.next_frame()
        assert frame.sequence_id == idx
        assert len(frame.signature) == 128
        verify_key.verify(canonical_frame_payload(frame), bytes.fromhex(frame.signature))
        assert replay.check_replay(frame) is True
        assert kinematics.evaluate_kinematics(frame) is True

    assert seed.encode().hex() not in repr(emitter)


def test_ed25519_signing_determinism_normalization_and_tamper_detection() -> None:
    seed = SigningKey.generate()
    emitter = FlightTrajectoryEmitter(
        drone_id="UAV-CRYPTO",
        waypoints=default_pune_patrol_waypoints(),
        start_timestamp_ns=1_700_000_000_000_000_000,
        signing_key=seed.encode().hex(),
    )
    frame_a = emitter.frame_at(3)
    frame_b = emitter.frame_at(3)
    assert frame_a.signature == frame_b.signature

    verify_key = VerifyKey(bytes.fromhex(emitter.public_key_hex))
    verify_key.verify(canonical_frame_payload(frame_a), bytes.fromhex(frame_a.signature))

    # Canonicalization aligns -0.0 and whitespace-padded drone_id between returned frame & payload
    raw_neg_zero = TelemetryFrame(
        drone_id=" UAV-NORM ",
        sequence_id=0,
        timestamp_utc_ns=1_700_000_000_000_000_000,
        position=Coordinates(latitude=-0.0, longitude=0.0, altitude_msl=100.0),
        velocity=Vector3D(x=-0.0, y=0.0, z=0.0),
        signature="",
    )
    signed_norm = sign_telemetry_frame(raw_neg_zero, seed)
    assert signed_norm.drone_id == "UAV-NORM"
    assert not math.copysign(1.0, signed_norm.position.latitude) < 0
    assert not math.copysign(1.0, signed_norm.velocity.x) < 0
    wire_canonical = json.dumps(
        signed_norm.model_dump(mode="json", exclude={"signature"}),
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    verify_key.verify(wire_canonical, bytes.fromhex(signed_norm.signature))

    spoofed = frame_a.model_copy(
        update={
            "position": Coordinates(
                latitude=frame_a.position.latitude + 0.005,
                longitude=frame_a.position.longitude,
                altitude_msl=frame_a.position.altitude_msl,
            )
        }
    )
    with pytest.raises(BadSignatureError):
        verify_key.verify(canonical_frame_payload(spoofed), bytes.fromhex(spoofed.signature))

    with pytest.raises(ValueError):
        FlightTrajectoryEmitter(
            drone_id="BAD-HEX",
            waypoints=default_pune_patrol_waypoints(),
            signing_key="zz" * 32,
        )
    with pytest.raises(ValueError):
        FlightTrajectoryEmitter(
            drone_id="SHORT-BYTES",
            waypoints=default_pune_patrol_waypoints(),
            signing_key=b"\x01" * 16,
        )
    with pytest.raises(TypeError):
        sign_telemetry_frame(frame_a, None)  # type: ignore[arg-type]


def test_mavlink_payload_bridge_and_overflow_guards() -> None:
    seed = SigningKey.generate()
    emitter = FlightTrajectoryEmitter(
        drone_id="UAV-MAV",
        waypoints=default_pune_patrol_waypoints(),
        start_timestamp_ns=1_700_000_005_000_000_000,
        signing_key=seed,
    )
    signed = emitter.next_frame()
    mav = to_mavlink_payload_dict(signed)
    assert mav["mavlink_msg"] == "GLOBAL_POSITION_INT"
    assert mav["lat"] == round(signed.position.latitude * 1e7)
    assert mav["lon"] == round(signed.position.longitude * 1e7)
    assert mav["alt"] == round(signed.position.altitude_msl * 1000.0)
    assert mav["vx"] == round(signed.velocity.x * 100.0)
    assert mav["vy"] == round(signed.velocity.y * 100.0)
    assert mav["vz"] == round(signed.velocity.z * 100.0)
    assert mav["time_boot_ms"] == (signed.timestamp_utc_ns // 1_000_000) & 0xFFFFFFFF
    assert mav["signature"] == signed.signature

    # Reject unsigned / invalid signature frames
    with pytest.raises(ValueError):
        to_mavlink_payload_dict(signed.model_copy(update={"signature": ""}))
    with pytest.raises(ValueError):
        to_mavlink_payload_dict(signed.model_copy(update={"signature": " " * 128}))

    # Reject MAVLink int32_t altitude and int16_t velocity wire overflows cleanly
    for bad_alt in (3_000_000.0, 1e308):
        oversize_alt = signed.model_copy(
            update={"position": Coordinates(latitude=18.5, longitude=73.8, altitude_msl=bad_alt)}
        )
        with pytest.raises(ValueError):
            to_mavlink_payload_dict(oversize_alt)

    for bad_vx in (400.0, 1e308):
        oversize_vel = signed.model_copy(update={"velocity": Vector3D(x=bad_vx, y=0.0, z=0.0)})
        with pytest.raises(ValueError):
            to_mavlink_payload_dict(oversize_vel)


def test_udp_loopback_security_guards_and_ipv4_ipv6_roundtrip() -> None:
    seed = SigningKey.generate()
    emitter = FlightTrajectoryEmitter(
        drone_id="UAV-UDP-01",
        waypoints=default_pune_patrol_waypoints(),
        start_timestamp_ns=1_700_000_000_000_000_000,
        signing_key=seed,
    )
    signed_frame = emitter.next_frame()

    # SSRF / external target / truthiness / hostname blocks
    unspecified_ip = ".".join(["0"] * 4)
    for bad_host in ("8.8.8.8", "example.com", unspecified_ip, "169.254.169.254", ""):
        with pytest.raises(ValueError):
            TelemetryUdpSender(host=bad_host, port=14550)
    with pytest.raises(TypeError):
        TelemetryUdpSender(host="8.8.8.8", allow_non_loopback="false")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        TelemetryUdpSender(host="127.0.0.1", port=True)

    # IPv4 loopback roundtrip + strict 128-hex signature check (no whitespace bypass)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rx:
        rx.bind(("127.0.0.1", 0))
        rx.settimeout(1.0)
        port = rx.getsockname()[1]

        tx = TelemetryUdpSender(host="127.0.0.1", port=port)
        with tx:
            for bad_sig in ("UNSIGNED", " " * 128, ("aa" * 32) + (" " * 64)):
                with pytest.raises(ValueError):
                    tx.send_frame(signed_frame.model_copy(update={"signature": bad_sig}))

            assert tx.send_frame(signed_frame) > 0

        # Closed sender must fail with RuntimeError
        with pytest.raises(RuntimeError):
            tx.send_frame(signed_frame)

        raw_bytes, _ = rx.recvfrom(4096)
        decoded = TelemetryFrame(**json.loads(raw_bytes.decode("utf-8")))
        VerifyKey(bytes.fromhex(emitter.public_key_hex)).verify(
            canonical_frame_payload(decoded),
            bytes.fromhex(decoded.signature),
        )

    # IPv6 loopback test if environment supports AF_INET6 loopback
    try:
        rx6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    except OSError:
        rx6 = None
    if rx6 is not None:
        try:
            rx6.bind(("::1", 0))
            rx6.settimeout(1.0)
            port6 = rx6.getsockname()[1]
            with TelemetryUdpSender(host="::1", port=port6) as tx6:
                assert tx6.send_frame(signed_frame) > 0
            raw6, _ = rx6.recvfrom(4096)
            assert json.loads(raw6.decode("utf-8"))["signature"] == signed_frame.signature
        except OSError:
            pass
        finally:
            rx6.close()


def test_malformed_model_construct_frames_fail_closed() -> None:
    nan_frame = TelemetryFrame.model_construct(
        drone_id="NAN-1",
        sequence_id=0,
        timestamp_utc_ns=1_700_000_000_000_000_000,
        position=Coordinates.model_construct(
            latitude=float("nan"), longitude=73.8, altitude_msl=100.0
        ),
        velocity=Vector3D(x=0.0, y=0.0, z=0.0),
        signature="",
    )
    huge_seq = TelemetryFrame.model_construct(
        drone_id="HUGE-SEQ",
        sequence_id=10**100,
        timestamp_utc_ns=1_700_000_000_000_000_000,
        position=Coordinates(latitude=18.5, longitude=73.8, altitude_msl=100.0),
        velocity=Vector3D(x=0.0, y=0.0, z=0.0),
        signature="",
    )
    bool_ts = TelemetryFrame.model_construct(
        drone_id="BOOL-TS",
        sequence_id=0,
        timestamp_utc_ns=True,
        position=Coordinates(latitude=18.5, longitude=73.8, altitude_msl=100.0),
        velocity=Vector3D(x=0.0, y=0.0, z=0.0),
        signature="",
    )
    for bad_frame in (nan_frame, huge_seq, bool_ts):
        with pytest.raises((TypeError, ValueError)):
            canonical_frame_payload(bad_frame)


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

    far = Coordinates(latitude=18.5254, longitude=73.8567, altitude_msl=100.0)
    with pytest.raises(ValueError):
        FlightTrajectoryEmitter(drone_id="FAST", waypoints=[p1, far], leg_duration_sec=10.0)

    steep_drop = Coordinates(latitude=18.5204, longitude=73.8567, altitude_msl=10.0)
    with pytest.raises(ValueError):
        FlightTrajectoryEmitter(drone_id="DROP", waypoints=[p1, steep_drop], leg_duration_sec=10.0)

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

    seed = SigningKey.generate()
    start = time.perf_counter()
    far_frame = generate_mock_telemetry("UAV-O1", 1_000_000_000, signing_key=seed)
    elapsed = time.perf_counter() - start
    assert elapsed < 0.1
    assert far_frame.sequence_id == 1_000_000_000
    assert far_frame.timestamp_utc_ns > 0
    assert math.isfinite(far_frame.position.latitude)
    seed.verify_key.verify(canonical_frame_payload(far_frame), bytes.fromhex(far_frame.signature))

    with pytest.raises(ValueError):
        generate_mock_telemetry("UAV-OVERFLOW", 2**62, signing_key=seed)

    kf = KinematicFilter()
    rg = ReplayGuard()
    for seq in range(12):
        f = generate_mock_telemetry("UAV-SEQ", seq, signing_key=seed)
        seed.verify_key.verify(canonical_frame_payload(f), bytes.fromhex(f.signature))
        assert rg.check_replay(f) is True
        assert kf.evaluate_kinematics(f) is True


def test_signing_latency_under_two_milliseconds_per_frame() -> None:
    emitter = FlightTrajectoryEmitter(
        drone_id="UAV-BENCH",
        waypoints=default_pune_patrol_waypoints(),
        start_timestamp_ns=1_700_000_000_000_000_000,
    )
    start_ns = time.perf_counter_ns()
    for _ in range(500):
        emitter.next_frame()
    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
    assert (elapsed_ms / 500) < 2.0
