import gc
import io
import json
import logging
import threading
import time
import warnings
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from nacl.signing import SigningKey

from contracts.telemetry_frame import Coordinates, TelemetryFrame, Vector3D
from services.ingress_gateway.crypto.verifier import Ed25519Verifier
from services.ingress_gateway.filters.kinematics import KinematicFilter
from services.ingress_gateway.filters.replay_guard import ReplayGuard


def _build_signed_frame(
    signing_key: SigningKey,
    *,
    drone_id: str = "DRONE-01",
    sequence_id: int = 1,
    timestamp_utc_ns: int = 1_700_000_000_000_000_000,
    latitude: float = 18.5204,
    longitude: float = 73.8567,
    altitude_msl: float = 560.0,
    vx: float = 1.0,
    vy: float = 5.0,
    vz: float = 0.0,
    uppercase_sig: bool = False,
) -> TelemetryFrame:
    unsigned = TelemetryFrame(
        drone_id=drone_id,
        sequence_id=sequence_id,
        timestamp_utc_ns=timestamp_utc_ns,
        position=Coordinates(latitude=latitude, longitude=longitude, altitude_msl=altitude_msl),
        velocity=Vector3D(x=vx, y=vy, z=vz),
        signature="00" * 64,
    )
    canonical = Ed25519Verifier.canonicalize_frame(unsigned)
    sig_hex = signing_key.sign(canonical).signature.hex()
    if uppercase_sig:
        sig_hex = sig_hex.upper()
    return unsigned.model_copy(update={"signature": sig_hex})


def test_canonicalize_frame_matches_independent_json_wire_format() -> None:
    sk = SigningKey.generate()
    verifier = Ed25519Verifier(sk.verify_key.encode().hex())
    sentinel_sig = "ab" * 64
    frame = TelemetryFrame(
        drone_id="DRONE-\u03b1-01",
        sequence_id=7,
        timestamp_utc_ns=1_700_000_000_123_456_789,
        position=Coordinates(latitude=18.5204, longitude=73.8567, altitude_msl=-12.5),
        velocity=Vector3D(x=1.5, y=-2.25, z=0.0),
        signature=sentinel_sig,
    )

    # Independent wire specification: sorted keys, compact separators, ASCII-escaped UTF-8,
    # and complete exclusion of the signature field.
    expected_bytes = (
        b'{"drone_id":"DRONE-\\u03b1-01",'
        b'"position":{"altitude_msl":-12.5,"latitude":18.5204,"longitude":73.8567},'
        b'"sequence_id":7,'
        b'"timestamp_utc_ns":1700000000123456789,'
        b'"velocity":{"x":1.5,"y":-2.25,"z":0.0}}'
    )

    actual_bytes = Ed25519Verifier.canonicalize_frame(frame)
    assert isinstance(actual_bytes, bytes)
    assert actual_bytes == expected_bytes
    assert b'"signature"' not in actual_bytes
    assert sentinel_sig.encode("utf-8") not in actual_bytes

    signed_independently = frame.model_copy(
        update={"signature": sk.sign(expected_bytes).signature.hex()}
    )
    assert verifier.verify_frame(signed_independently) is True


def test_accepts_valid_signed_frames_boundaries_and_preserves_frame() -> None:
    sk = SigningKey.generate()
    pub_upper = sk.verify_key.encode().hex().upper()
    verifier = Ed25519Verifier(pub_upper)
    assert verifier.is_key_loaded is True
    assert verifier.public_key == pub_upper

    frame_lower = _build_signed_frame(sk, sequence_id=1)
    frame_upper = _build_signed_frame(sk, sequence_id=2, uppercase_sig=True)
    frame_boundaries = _build_signed_frame(
        sk,
        drone_id="UAV-\u03b1-01",
        sequence_id=0,
        timestamp_utc_ns=0,
        latitude=-90.0,
        longitude=180.0,
        altitude_msl=-0.0,
    )
    frame_max_bounds = _build_signed_frame(
        sk,
        sequence_id=3,
        latitude=90.0,
        longitude=-180.0,
    )
    snapshot = frame_lower.model_dump()

    assert verifier.verify_frame(frame_lower) is True
    assert verifier.verify_frame(frame_upper) is True
    assert verifier.verify_frame(frame_boundaries) is True
    assert verifier.verify_frame(frame_max_bounds) is True
    assert frame_lower.model_dump() == snapshot


@pytest.mark.parametrize(
    "tamper_update",
    [
        {"position": Coordinates(latitude=18.5254, longitude=73.8567, altitude_msl=560.0)},
        {"position": Coordinates(latitude=18.5204, longitude=73.8617, altitude_msl=560.0)},
        {"position": Coordinates(latitude=18.5204, longitude=73.8567, altitude_msl=561.0)},
        {"velocity": Vector3D(x=9.0, y=5.0, z=0.0)},
        {"velocity": Vector3D(x=1.0, y=9.0, z=0.0)},
        {"velocity": Vector3D(x=1.0, y=5.0, z=-3.0)},
        {"sequence_id": 2},
        {"timestamp_utc_ns": 1_700_000_000_000_000_001},
        {"drone_id": "DRONE-99"},
    ],
)
def test_drops_tampered_telemetry_fields(tamper_update: dict[str, Any]) -> None:
    sk = SigningKey.generate()
    verifier = Ed25519Verifier(sk.verify_key.encode().hex())
    valid_frame = _build_signed_frame(sk)
    tampered_frame = valid_frame.model_copy(update=tamper_update)

    assert verifier.verify_frame(tampered_frame) is False


@pytest.mark.parametrize(
    "bad_signature",
    [
        "",
        "   ",
        "UNINITIALIZED_TEST_SIGNATURE",
        "zz" * 64,
        "0x" + ("00" * 63),
        "00" * 63,
        "00" * 65,
        "0" * 127,
        ("00 " * 42) + "00",
        "\u00e9" * 128,
    ],
)
def test_drops_blank_bad_hex_whitespace_and_wrong_length_signatures(
    bad_signature: str,
) -> None:
    sk = SigningKey.generate()
    verifier = Ed25519Verifier(sk.verify_key.encode().hex())
    valid_frame = _build_signed_frame(sk)
    corrupted = valid_frame.model_copy(update={"signature": bad_signature})

    assert verifier.verify_frame(corrupted) is False


def test_drops_wrong_key_malformed_zero_and_mutated_public_keys() -> None:
    signer_key = SigningKey.generate()
    other_key = SigningKey.generate()
    frame = _build_signed_frame(signer_key)

    wrong_verifier = Ed25519Verifier(other_key.verify_key.encode().hex())
    assert wrong_verifier.is_key_loaded is True
    assert wrong_verifier.verify_frame(frame) is False

    # Includes 64-char whitespace-padded key decoding to 22 bytes (even hex pairs) + all-zero key
    for bad_pub_hex in (
        "",
        "not-hex",
        "00" * 31,
        ("00 " * 20) + "0000",
        "0x" + ("00" * 31),
        "00" * 32,
    ):
        broken_verifier = Ed25519Verifier(bad_pub_hex)
        assert broken_verifier.is_key_loaded is False
        assert broken_verifier.verify_frame(frame) is False

    non_str_verifier = Ed25519Verifier(12345)  # type: ignore[arg-type]
    assert non_str_verifier.is_key_loaded is False
    assert non_str_verifier.public_key == ""
    assert non_str_verifier.verify_frame(frame) is False

    # Mutating public_key resynchronizes VerifyKey instead of leaving stale key material
    wrong_verifier.public_key = signer_key.verify_key.encode().hex()
    assert wrong_verifier.is_key_loaded is True
    assert wrong_verifier.verify_frame(frame) is True
    wrong_verifier.public_key = "corrupted"
    assert wrong_verifier.is_key_loaded is False
    assert wrong_verifier.verify_frame(frame) is False


def test_fail_closed_on_incomplete_model_construct_and_non_frame_inputs() -> None:
    sk = SigningKey.generate()
    verifier = Ed25519Verifier(sk.verify_key.encode().hex())
    valid = _build_signed_frame(sk)

    missing_top = TelemetryFrame.model_construct(drone_id="DRONE-01")
    missing_coord_lat = TelemetryFrame.model_construct(
        drone_id="DRONE-01",
        sequence_id=1,
        timestamp_utc_ns=1_700_000_000_000_000_000,
        position=Coordinates.model_construct(longitude=73.8567, altitude_msl=560.0),
        velocity=Vector3D(x=0.0, y=0.0, z=0.0),
        signature=valid.signature,
    )
    missing_vel_y = TelemetryFrame.model_construct(
        drone_id="DRONE-01",
        sequence_id=1,
        timestamp_utc_ns=1_700_000_000_000_000_000,
        position=Coordinates(latitude=18.5204, longitude=73.8567, altitude_msl=560.0),
        velocity=Vector3D.model_construct(x=0.0, z=0.0),
        signature=valid.signature,
    )
    missing_sig = TelemetryFrame.model_construct(
        drone_id="DRONE-01",
        sequence_id=1,
        timestamp_utc_ns=1_700_000_000_000_000_000,
        position=Coordinates(latitude=18.5204, longitude=73.8567, altitude_msl=560.0),
        velocity=Vector3D(x=0.0, y=0.0, z=0.0),
    )
    non_str_sig = valid.model_copy(update={"signature": None})

    for malformed in (missing_top, missing_coord_lat, missing_vel_y, missing_sig, non_str_sig):
        assert verifier.verify_frame(malformed) is False

    assert verifier.verify_frame(None) is False  # type: ignore[arg-type]
    assert verifier.verify_frame({"drone_id": "DRONE-01"}) is False  # type: ignore[arg-type]
    assert verifier.verify_frame(valid.model_copy(update={"drone_id": "   "})) is False

    with pytest.raises(TypeError):
        Ed25519Verifier.canonicalize_frame("bad")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        Ed25519Verifier.canonicalize_frame(missing_top)


@pytest.mark.parametrize(
    ("pos_obj", "vel_obj", "seq_val", "ts_val"),
    [
        (
            Coordinates.model_construct(latitude=float("nan"), longitude=73.8567, altitude_msl=5.0),
            Vector3D(x=0.0, y=0.0, z=0.0),
            1,
            1_700_000_000_000_000_000,
        ),
        (
            Coordinates.model_construct(latitude=18.52, longitude=float("inf"), altitude_msl=5.0),
            Vector3D(x=0.0, y=0.0, z=0.0),
            1,
            1_700_000_000_000_000_000,
        ),
        (
            Coordinates(latitude=18.52, longitude=73.85, altitude_msl=float("-inf")),
            Vector3D(x=0.0, y=0.0, z=0.0),
            1,
            1_700_000_000_000_000_000,
        ),
        (
            Coordinates(latitude=18.52, longitude=73.85, altitude_msl=5.0),
            Vector3D(x=float("inf"), y=0.0, z=0.0),
            1,
            1_700_000_000_000_000_000,
        ),
        (
            Coordinates(latitude=18.52, longitude=73.85, altitude_msl=5.0),
            Vector3D(x=0.0, y=float("nan"), z=float("-inf")),
            1,
            1_700_000_000_000_000_000,
        ),
        (
            Coordinates.model_construct(latitude=18.52, longitude=73.85, altitude_msl="bad-alt"),
            Vector3D(x=0.0, y=0.0, z=0.0),
            1,
            1_700_000_000_000_000_000,
        ),
        (
            Coordinates(latitude=18.52, longitude=73.85, altitude_msl=5.0),
            Vector3D.model_construct(x=0.0, y="oops", z=None),
            1,
            1_700_000_000_000_000_000,
        ),
        (
            Coordinates.model_construct(latitude=18.52, longitude=73.85, altitude_msl=True),
            Vector3D(x=0.0, y=0.0, z=0.0),
            1,
            1_700_000_000_000_000_000,
        ),
        (
            Coordinates.model_construct(latitude=95.0, longitude=73.85, altitude_msl=5.0),
            Vector3D(x=0.0, y=0.0, z=0.0),
            1,
            1_700_000_000_000_000_000,
        ),
        (
            Coordinates.model_construct(latitude=18.52, longitude=181.0, altitude_msl=5.0),
            Vector3D(x=0.0, y=0.0, z=0.0),
            1,
            1_700_000_000_000_000_000,
        ),
        (
            Coordinates(latitude=18.52, longitude=73.85, altitude_msl=5.0),
            Vector3D(x=0.0, y=0.0, z=0.0),
            True,
            1_700_000_000_000_000_000,
        ),
        (
            Coordinates(latitude=18.52, longitude=73.85, altitude_msl=5.0),
            Vector3D(x=0.0, y=0.0, z=0.0),
            -1,
            1_700_000_000_000_000_000,
        ),
        (
            Coordinates(latitude=18.52, longitude=73.85, altitude_msl=5.0),
            Vector3D(x=0.0, y=0.0, z=0.0),
            1,
            False,
        ),
    ],
)
def test_rejects_non_finite_non_numeric_bool_and_out_of_range_fields(
    pos_obj: Coordinates,
    vel_obj: Vector3D,
    seq_val: Any,
    ts_val: Any,
    caplog: pytest.LogCaptureFixture,
) -> None:
    sk = SigningKey.generate()
    verifier = Ed25519Verifier(sk.verify_key.encode().hex())
    raw_payload = {
        "drone_id": "DRONE-01",
        "position": {
            "altitude_msl": pos_obj.altitude_msl,
            "latitude": pos_obj.latitude,
            "longitude": pos_obj.longitude,
        },
        "sequence_id": seq_val,
        "timestamp_utc_ns": ts_val,
        "velocity": {"x": vel_obj.x, "y": vel_obj.y, "z": vel_obj.z},
    }
    raw_bytes = json.dumps(
        raw_payload, sort_keys=True, separators=(",", ":"), allow_nan=True
    ).encode("utf-8")
    forged_raw = TelemetryFrame.model_construct(
        drone_id="DRONE-01",
        sequence_id=seq_val,
        timestamp_utc_ns=ts_val,
        position=pos_obj,
        velocity=vel_obj,
        signature=sk.sign(raw_bytes).signature.hex(),
    )
    with caplog.at_level(logging.WARNING):
        assert verifier.verify_frame(forged_raw) is False

    assert len(caplog.records) == 1
    assert "[CHECK-1]" in caplog.records[0].getMessage()
    assert "[CHECK-4]" not in caplog.records[0].getMessage()

    with pytest.raises(ValueError):
        Ed25519Verifier.canonicalize_frame(forged_raw)


def test_rejects_extreme_4300_digit_sequence_and_timestamp_safely(
    caplog: pytest.LogCaptureFixture,
) -> None:
    sk = SigningKey.generate()
    verifier = Ed25519Verifier(sk.verify_key.encode().hex())
    huge_int = 10**5000
    medium_huge_int = 10**500

    big_seq = TelemetryFrame.model_construct(
        drone_id="DRONE-01",
        sequence_id=huge_int,
        timestamp_utc_ns=1_700_000_000_000_000_000,
        position=Coordinates(latitude=18.52, longitude=73.85, altitude_msl=10.0),
        velocity=Vector3D(x=0.0, y=0.0, z=0.0),
        signature="00" * 64,
    )
    big_ts = TelemetryFrame.model_construct(
        drone_id="DRONE-01",
        sequence_id=1,
        timestamp_utc_ns=huge_int,
        position=Coordinates(latitude=18.52, longitude=73.85, altitude_msl=10.0),
        velocity=Vector3D(x=0.0, y=0.0, z=0.0),
        signature="00" * 64,
    )
    big_seq_bad_sig = big_seq.model_copy(update={"signature": ""})
    med_seq = big_seq.model_copy(update={"sequence_id": medium_huge_int})

    # Attach strict StreamHandler to prove logging never hits 4300-digit ValueError
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    verifier_logger = logging.getLogger("services.ingress_gateway.crypto.verifier")
    old_raise = logging.raiseExceptions
    logging.raiseExceptions = True
    verifier_logger.addHandler(handler)
    try:
        with caplog.at_level(logging.WARNING):
            assert verifier.verify_frame(big_seq) is False
            assert verifier.verify_frame(big_ts) is False
            assert verifier.verify_frame(big_seq_bad_sig) is False
            assert verifier.verify_frame(med_seq) is False
    finally:
        verifier_logger.removeHandler(handler)
        logging.raiseExceptions = old_raise

    logged = stream.getvalue()
    assert len(caplog.records) == 4
    assert "<int:" in logged
    assert len(logged) < 1_000

    with pytest.raises(ValueError):
        Ed25519Verifier.canonicalize_frame(big_seq)
    with pytest.raises(ValueError):
        Ed25519Verifier.canonicalize_frame(big_ts)


def test_rejects_extreme_integer_overflow_without_leaking_overflow_error(
    caplog: pytest.LogCaptureFixture,
) -> None:
    sk = SigningKey.generate()
    verifier = Ed25519Verifier(sk.verify_key.encode().hex())
    huge_alt = TelemetryFrame.model_construct(
        drone_id="DRONE-01",
        sequence_id=1,
        timestamp_utc_ns=1_700_000_000_000_000_000,
        position=Coordinates.model_construct(latitude=18.52, longitude=73.85, altitude_msl=10**400),
        velocity=Vector3D(x=0.0, y=0.0, z=0.0),
        signature="00" * 64,
    )
    huge_vel = TelemetryFrame.model_construct(
        drone_id="DRONE-01",
        sequence_id=1,
        timestamp_utc_ns=1_700_000_000_000_000_000,
        position=Coordinates(latitude=18.52, longitude=73.85, altitude_msl=10.0),
        velocity=Vector3D.model_construct(x=10**400, y=0.0, z=0.0),
        signature="00" * 64,
    )

    with caplog.at_level(logging.WARNING):
        assert verifier.verify_frame(huge_alt) is False
        assert verifier.verify_frame(huge_vel) is False

    assert all(rec.levelno == logging.WARNING for rec in caplog.records)
    assert all("overflowing" in rec.getMessage() for rec in caplog.records)

    with pytest.raises(ValueError):
        Ed25519Verifier.canonicalize_frame(huge_alt)
    with pytest.raises(ValueError):
        Ed25519Verifier.canonicalize_frame(huge_vel)


def test_sanitizes_crafted_exception_messages_in_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    class CraftedErrorCoords(Coordinates):
        def __getattribute__(self, name: str) -> Any:
            if name == "latitude":
                raise AttributeError("missing\n[CRITICAL] FAKE\r\x1b[31m")
            return super().__getattribute__(name)

    sk = SigningKey.generate()
    verifier = Ed25519Verifier(sk.verify_key.encode().hex())
    bad_frame = TelemetryFrame.model_construct(
        drone_id="DRONE-01",
        sequence_id=1,
        timestamp_utc_ns=1_700_000_000_000_000_000,
        position=CraftedErrorCoords.model_construct(longitude=73.85, altitude_msl=10.0),
        velocity=Vector3D(x=0.0, y=0.0, z=0.0),
        signature="00" * 64,
    )

    with caplog.at_level(logging.WARNING):
        assert verifier.verify_frame(bad_frame) is False

    assert len(caplog.records) == 1
    logged_msg = caplog.records[0].getMessage()
    assert "\n" not in logged_msg
    assert "\r" not in logged_msg
    assert "\x1b" not in logged_msg


def test_concurrent_key_rotation_and_verification_are_thread_safe() -> None:
    sk_a = SigningKey.generate()
    sk_b = SigningKey.generate()
    pub_a = sk_a.verify_key.encode().hex()
    pub_b = sk_b.verify_key.encode().hex()
    frame_a = _build_signed_frame(sk_a, sequence_id=1)
    frame_b = _build_signed_frame(sk_b, sequence_id=2)
    min_reader_iterations = 200

    # Part A: Rotating across distinct valid and invalid keys never leaks torn public_key
    # values, non-bool return values, or unhandled exceptions.
    verifier = Ed25519Verifier(pub_a)
    allowed_pub_states = {pub_a, pub_b, "invalid"}
    mixed_barrier = threading.Barrier(3)
    reader_done = [threading.Event(), threading.Event()]
    stop_mixed = threading.Event()

    def mixed_writer() -> None:
        mixed_barrier.wait(timeout=5.0)
        try:
            idx = 0
            while idx < 300 or not all(ev.is_set() for ev in reader_done):
                verifier.public_key = (pub_a, pub_b, "invalid")[idx % 3]
                idx += 1
                if idx >= 50_000:
                    break
        finally:
            stop_mixed.set()

    def mixed_reader(reader_idx: int) -> int:
        mixed_barrier.wait(timeout=5.0)
        iterations = 0
        try:
            while not stop_mixed.is_set() or iterations < min_reader_iterations:
                assert verifier.public_key in allowed_pub_states
                assert type(verifier.is_key_loaded) is bool
                res_a = verifier.verify_frame(frame_a)
                res_b = verifier.verify_frame(frame_b)
                assert type(res_a) is bool
                assert type(res_b) is bool
                iterations += 1
                if iterations >= min_reader_iterations:
                    reader_done[reader_idx].set()
        finally:
            reader_done[reader_idx].set()
        return iterations

    with ThreadPoolExecutor(max_workers=3) as pool:
        w_fut = pool.submit(mixed_writer)
        r1_fut = pool.submit(mixed_reader, 0)
        r2_fut = pool.submit(mixed_reader, 1)
        w_fut.result(timeout=10.0)
        assert r1_fut.result(timeout=10.0) >= min_reader_iterations
        assert r2_fut.result(timeout=10.0) >= min_reader_iterations

    # Part B: Re-assigning equivalent encodings of the same key (lower <-> upper hex)
    # must never expose a transient False gap to concurrent verification calls.
    verifier.public_key = pub_a
    same_barrier = threading.Barrier(2)
    same_reader_done = threading.Event()
    stop_same = threading.Event()

    def same_key_writer() -> None:
        same_barrier.wait(timeout=5.0)
        try:
            idx = 0
            while idx < 300 or not same_reader_done.is_set():
                verifier.public_key = pub_a.upper() if idx % 2 == 0 else pub_a
                idx += 1
                if idx >= 50_000:
                    break
        finally:
            stop_same.set()

    def same_key_reader() -> int:
        same_barrier.wait(timeout=5.0)
        iterations = 0
        try:
            while not stop_same.is_set() or iterations < min_reader_iterations:
                assert verifier.is_key_loaded is True
                assert verifier.verify_frame(frame_a) is True
                assert verifier.verify_frame(frame_b) is False
                iterations += 1
                if iterations >= min_reader_iterations:
                    same_reader_done.set()
        finally:
            same_reader_done.set()
        return iterations

    with ThreadPoolExecutor(max_workers=2) as pool:
        sw_fut = pool.submit(same_key_writer)
        sr_fut = pool.submit(same_key_reader)
        sw_fut.result(timeout=10.0)
        assert sr_fut.result(timeout=10.0) >= min_reader_iterations

    verifier.public_key = pub_a
    assert verifier.is_key_loaded is True
    assert verifier.verify_frame(frame_a) is True
    assert verifier.verify_frame(frame_b) is False


def test_rejects_signed_non_numeric_altitude_without_pydantic_warnings() -> None:
    sk = SigningKey.generate()
    verifier = Ed25519Verifier(sk.verify_key.encode().hex())
    bad_alt = TelemetryFrame.model_construct(
        drone_id="DRONE-01",
        sequence_id=1,
        timestamp_utc_ns=1_700_000_000_000_000_000,
        position=Coordinates.model_construct(
            latitude=18.52, longitude=73.85, altitude_msl="bad-alt"
        ),
        velocity=Vector3D(x=0.0, y=0.0, z=0.0),
        signature="00" * 64,
    )
    raw_payload = {
        "drone_id": "DRONE-01",
        "position": {"altitude_msl": "bad-alt", "latitude": 18.52, "longitude": 73.85},
        "sequence_id": 1,
        "timestamp_utc_ns": 1_700_000_000_000_000_000,
        "velocity": {"x": 0.0, "y": 0.0, "z": 0.0},
    }
    raw_bytes = json.dumps(raw_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signed_bad = bad_alt.model_copy(update={"signature": sk.sign(raw_bytes).signature.hex()})

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        assert verifier.verify_frame(signed_bad) is False
    assert caught == []


def test_sanitizes_untrusted_drone_id_in_rejection_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    sk = SigningKey.generate()
    verifier = Ed25519Verifier(sk.verify_key.encode().hex())
    malicious_id = "DRONE-01\n[CRITICAL] FAKE BREACH\r\x1b[31m\u2028" + ("X" * 100)
    bad_frame = _build_signed_frame(sk, drone_id=malicious_id).model_copy(
        update={"signature": "00" * 64}
    )

    with caplog.at_level(logging.WARNING):
        assert verifier.verify_frame(bad_frame) is False

    assert len(caplog.records) == 1
    logged_msg = caplog.records[0].getMessage()
    assert "\n" not in logged_msg
    assert "\r" not in logged_msg
    assert "\x1b" not in logged_msg
    assert "\u2028" not in logged_msg
    assert "..." in logged_msg


def test_integrates_cleanly_in_sequential_ingress_pipeline() -> None:
    sk = SigningKey.generate()
    verifier = Ed25519Verifier(sk.verify_key.encode().hex())
    replay_guard = ReplayGuard(window_size=100)
    kinematics = KinematicFilter()

    t0 = 1_700_000_000_000_000_000
    f1 = _build_signed_frame(sk, sequence_id=1, timestamp_utc_ns=t0, latitude=18.5204)
    f2 = _build_signed_frame(
        sk, sequence_id=2, timestamp_utc_ns=t0 + 1_000_000_000, latitude=18.5205
    )
    spoof = f2.model_copy(
        update={
            "sequence_id": 3,
            "position": Coordinates(latitude=18.5254, longitude=73.8567, altitude_msl=560.0),
        }
    )
    f3_clean = _build_signed_frame(
        sk, sequence_id=3, timestamp_utc_ns=t0 + 2_000_000_000, latitude=18.5206
    )

    for clean in (f1, f2):
        assert (
            verifier.verify_frame(clean)
            and replay_guard.check_replay(clean)
            and kinematics.evaluate_kinematics(clean)
        ) is True

    # Tampered frame fails at Stage 1 without polluting Stage 2/3 state
    assert verifier.verify_frame(spoof) is False

    # Subsequent legitimate frame with seq=3 still clears all three stages
    assert (
        verifier.verify_frame(f3_clean)
        and replay_guard.check_replay(f3_clean)
        and kinematics.evaluate_kinematics(f3_clean)
    ) is True


def test_microbenchmark_p95_under_half_millisecond_over_2000_frames() -> None:
    sk = SigningKey.generate()
    verifier = Ed25519Verifier(sk.verify_key.encode().hex())
    t0 = 1_700_000_000_000_000_000

    frames = [
        _build_signed_frame(
            sk,
            sequence_id=i,
            timestamp_utc_ns=t0 + (i * 20_000_000),
            latitude=18.5204 + (i * 0.0000018),
            vy=10.0,
        )
        for i in range(2_000)
    ]

    # Warmup and GC sweep outside timed section
    for frame in frames[:50]:
        assert verifier.verify_frame(frame) is True
    gc.collect()

    latencies_ns: list[int] = [0] * len(frames)
    results: list[bool] = [False] * len(frames)
    for idx, frame in enumerate(frames):
        start_ns = time.perf_counter_ns()
        ok = verifier.verify_frame(frame)
        latencies_ns[idx] = time.perf_counter_ns() - start_ns
        results[idx] = ok

    assert all(results)
    latencies_ns.sort()
    n = len(latencies_ns)
    p50_ms = latencies_ns[int(0.50 * n) - 1] / 1_000_000.0
    p95_ms = latencies_ns[int(0.95 * n) - 1] / 1_000_000.0
    p99_ms = latencies_ns[int(0.99 * n) - 1] / 1_000_000.0
    mean_ms = (sum(latencies_ns) / n) / 1_000_000.0

    print(
        f"Ed25519Verifier 2000-frame individual latency: "
        f"p50={p50_ms:.4f}ms p95={p95_ms:.4f}ms p99={p99_ms:.4f}ms mean={mean_ms:.4f}ms"
    )
    assert p95_ms < 0.5
