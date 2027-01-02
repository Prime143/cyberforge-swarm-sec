from __future__ import annotations

import json
import time

import pytest
from nacl.signing import SigningKey

from contracts.telemetry_frame import Coordinates, TelemetryFrame, Vector3D
from services.adversary_harness.mitm_proxy import (
    DEFAULT_LATITUDE_DRIFT_DEG,
    AdversaryProxy,
)
from services.ingress_gateway.crypto.verifier import Ed25519Verifier
from services.ingress_gateway.filters.kinematics import KinematicFilter
from services.ingress_gateway.filters.replay_guard import ReplayGuard


def _make_frame_bytes(
    drone_id: str = "DRONE-01",
    sequence_id: int = 1,
    ts_ns: int = 1_700_000_000_000_000_000,
    lat: float = 18.5204,
    lon: float = 73.8567,
    alt: float = 120.5,
    vx: float = 0.0,
    vy: float = 5.0,
    vz: float = 0.0,
    signature: str = "ab" * 64,
) -> bytes:
    frame = TelemetryFrame(
        drone_id=drone_id,
        sequence_id=sequence_id,
        timestamp_utc_ns=ts_ns,
        position=Coordinates(latitude=lat, longitude=lon, altitude_msl=alt),
        velocity=Vector3D(x=vx, y=vy, z=vz),
        signature=signature,
    )
    return json.dumps(
        frame.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


@pytest.mark.parametrize(
    "host",
    [
        "localhost",
        "LOCALHOST",
        "127.0.0.1",
        "127.255.255.254",
        "::1",
    ],
)
def test_accepts_lab_only_targets(host: str) -> None:
    proxy = AdversaryProxy(host, 14550)
    assert proxy.target[1] == 14550


@pytest.mark.parametrize(
    "host",
    [
        "",
        "   ",
        "8.8.8.8",
        "1.1.1.1",
        "0.0.0.0",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.10",
        "169.254.1.1",
        "100.64.0.1",
        "172.15.255.254",
        "172.32.0.1",
        "192.0.2.1",
        "224.0.0.1",
        "::ffff:8.8.8.8",
        "::ffff:127.0.0.1",
        "fe80::1",
        "example.com",
    ],
)
def test_rejects_non_lab_targets(host: str) -> None:
    with pytest.raises(ValueError):
        AdversaryProxy(host, 14550)


@pytest.mark.parametrize("bad_port", [0, -1, 65536])
def test_rejects_invalid_port_ranges(bad_port: int) -> None:
    with pytest.raises(ValueError):
        AdversaryProxy("127.0.0.1", bad_port)


@pytest.mark.parametrize("bad_port", [True, "14550"])
def test_rejects_invalid_port_types(bad_port: object) -> None:
    with pytest.raises(TypeError):
        AdversaryProxy("127.0.0.1", bad_port)  # type: ignore[arg-type]


def test_rejects_invalid_limits_and_non_string_host() -> None:
    with pytest.raises(TypeError):
        AdversaryProxy(123, 14550)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        AdversaryProxy(replay_buffer_size=0)
    with pytest.raises(ValueError):
        AdversaryProxy(max_tracked_drones=True)
    with pytest.raises(ValueError):
        AdversaryProxy(max_frame_bytes=-1)


def test_vector1_plus_0005_deg_latitude_spoof_and_kinematics_drop() -> None:
    proxy = AdversaryProxy("127.0.0.1", 14550)
    t0 = 1_700_000_000_000_000_000
    base_bytes = _make_frame_bytes(sequence_id=1, ts_ns=t0, lat=18.5204)
    next_bytes = _make_frame_bytes(sequence_id=2, ts_ns=t0 + 1_000_000_000, lat=18.5204)

    spoofed_bytes = proxy.intercept_and_tamper(next_bytes)
    original = TelemetryFrame.model_validate_json(next_bytes)
    spoofed = TelemetryFrame.model_validate_json(spoofed_bytes)

    assert spoofed.position.latitude == pytest.approx(
        original.position.latitude + DEFAULT_LATITUDE_DRIFT_DEG
    )
    assert spoofed.position.longitude == original.position.longitude
    assert spoofed.position.altitude_msl == original.position.altitude_msl
    assert spoofed.velocity == original.velocity
    assert spoofed.signature == original.signature
    assert spoofed.sequence_id == original.sequence_id
    assert spoofed.drone_id == original.drone_id

    kf = KinematicFilter()
    assert kf.evaluate_kinematics(TelemetryFrame.model_validate_json(base_bytes)) is True
    assert kf.evaluate_kinematics(spoofed) is False


def test_spoof_latitude_clamps_and_fails_closed_on_bad_drift() -> None:
    proxy = AdversaryProxy()
    polar_bytes = _make_frame_bytes(lat=89.998)
    clamped = TelemetryFrame.model_validate_json(proxy.spoof_latitude(polar_bytes))
    assert clamped.position.latitude == 90.0

    assert proxy.spoof_latitude(polar_bytes, drift_deg=float("nan")) == b""
    assert proxy.spoof_latitude(polar_bytes, drift_deg=float("inf")) == b""
    assert proxy.spoof_latitude(polar_bytes, drift_deg=True) == b""


def test_vector2_unsigned_and_forged_signature_tamper() -> None:
    proxy = AdversaryProxy()
    valid_bytes = _make_frame_bytes(signature="ab" * 64)

    unsigned_bytes = proxy.tamper_signature(valid_bytes, unsigned=True)
    unsigned_frame = TelemetryFrame.model_validate_json(unsigned_bytes)
    assert unsigned_frame.signature == ""
    assert unsigned_frame.position.latitude == 18.5204

    forged_bytes = proxy.tamper_signature(valid_bytes, unsigned=False)
    forged_frame = TelemetryFrame.model_validate_json(forged_bytes)
    assert len(forged_frame.signature) == 128
    assert forged_frame.signature != "ab" * 64
    assert forged_frame.signature.startswith("54")

    # Non-hex / already-forged sentinel still deterministically mutates
    non_hex_bytes = _make_frame_bytes(signature="UNINITIALIZED")
    non_hex_forged = TelemetryFrame.model_validate_json(proxy.tamper_signature(non_hex_bytes))
    assert len(non_hex_forged.signature) == 128
    assert non_hex_forged.signature == "de" * 64

    sentinel_bytes = _make_frame_bytes(signature="de" * 64)
    sentinel_forged = TelemetryFrame.model_validate_json(proxy.tamper_signature(sentinel_bytes))
    assert sentinel_forged.signature == "21" + ("de" * 63)


def test_ed25519_verifier_rejects_spoofed_unsigned_and_forged_frames() -> None:
    signing_key = SigningKey.generate()
    verifier = Ed25519Verifier(signing_key.verify_key.encode().hex())
    proxy = AdversaryProxy()

    unsigned_payload = TelemetryFrame(
        drone_id="DRONE-01",
        sequence_id=1,
        timestamp_utc_ns=1_700_000_000_000_000_000,
        position=Coordinates(latitude=18.5204, longitude=73.8567, altitude_msl=120.5),
        velocity=Vector3D(x=0.0, y=5.0, z=0.0),
        signature="",
    )
    canonical_body = json.dumps(
        unsigned_payload.model_dump(mode="json", exclude={"signature"}),
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    sig_hex = signing_key.sign(canonical_body).signature.hex()
    signed_frame = unsigned_payload.model_copy(update={"signature": sig_hex})
    signed_bytes = json.dumps(
        signed_frame.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")

    assert verifier.verify_frame(signed_frame) is True
    assert (
        verifier.verify_frame(TelemetryFrame.model_validate_json(proxy.intercept_and_tamper(signed_bytes)))
        is False
    )
    assert (
        verifier.verify_frame(
            TelemetryFrame.model_validate_json(proxy.tamper_signature(signed_bytes, unsigned=True))
        )
        is False
    )
    assert (
        verifier.verify_frame(
            TelemetryFrame.model_validate_json(proxy.tamper_signature(signed_bytes, unsigned=False))
        )
        is False
    )


def test_vector3_sequence_replay_capture_and_bounds() -> None:
    proxy = AdversaryProxy(replay_buffer_size=2, max_tracked_drones=2)
    guard = ReplayGuard(window_size=10)

    f1 = _make_frame_bytes(drone_id="D1", sequence_id=1)
    f2 = _make_frame_bytes(drone_id="D1", sequence_id=2)
    f3 = _make_frame_bytes(drone_id="D1", sequence_id=3)

    assert proxy.capture_frame(f1) is True
    assert proxy.capture_frame(f2) is True
    assert proxy.capture_frame(f3) is True

    # Buffer capped at 2 => oldest retained is seq 2, latest is seq 3
    oldest_replayed = TelemetryFrame.model_validate_json(proxy.replay_frame("D1", oldest=True))
    latest_replayed = TelemetryFrame.model_validate_json(proxy.replay_frame("D1", oldest=False))
    assert oldest_replayed.sequence_id == 2
    assert latest_replayed.sequence_id == 3

    # ReplayGuard accepts fresh seq 3, then drops captured replay of seq 3
    assert guard.check_replay(TelemetryFrame.model_validate_json(f3)) is True
    assert guard.check_replay(latest_replayed) is False

    # Drone LRU cap enforcement (D1 evicted after D2 & D3)
    assert proxy.capture_frame(_make_frame_bytes(drone_id="D2", sequence_id=1)) is True
    assert proxy.capture_frame(_make_frame_bytes(drone_id="D3", sequence_id=1)) is True
    assert proxy.replay_frame("D1") == b""
    assert proxy.replay_frame("   ") == b""
    assert proxy.replay_frame(None) == b""  # type: ignore[arg-type]
    assert len(proxy._replay_buffers) == 2


def test_vector4_malformed_fuzz_bytes_fail_closed_without_crash() -> None:
    proxy = AdversaryProxy()
    corpus_size = proxy.fuzz_corpus_size()
    assert corpus_size >= 8

    for idx in range(corpus_size):
        payload = proxy.generate_fuzz_payload(idx)
        assert proxy.intercept_and_tamper(payload) == b""
        assert proxy.spoof_latitude(payload) == b""
        assert proxy.tamper_signature(payload) == b""
        assert proxy.tamper_signature(payload, unsigned=True) == b""
        assert proxy.capture_frame(payload) is False

    # Wrap-around and invalid index handling
    assert proxy.generate_fuzz_payload(corpus_size) == proxy.generate_fuzz_payload(0)
    assert proxy.generate_fuzz_payload(True) == proxy.generate_fuzz_payload(0)

    # Non-bytes inputs fail safely
    assert proxy.intercept_and_tamper("not-bytes") == b""  # type: ignore[arg-type]
    assert proxy.intercept_and_tamper(None) == b""  # type: ignore[arg-type]
    assert proxy.capture_frame(12345) is False  # type: ignore[arg-type]


def test_microbenchmark_under_half_millisecond_per_frame() -> None:
    proxy = AdversaryProxy()
    frames = [_make_frame_bytes(sequence_id=i) for i in range(2_000)]

    start_ns = time.perf_counter_ns()
    for raw in frames:
        assert proxy.intercept_and_tamper(raw) != b""
    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
    assert (elapsed_ms / len(frames)) < 0.5
