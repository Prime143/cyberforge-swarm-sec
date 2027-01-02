"""Functional runtime smoke tests mirroring Dockerfile.gateway's container env."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey
from pydantic import ValidationError
from pymavlink.dialects.v20 import ardupilotmega

from contracts.telemetry_frame import Coordinates, TelemetryFrame, Vector3D
from infra.scripts.chaos_injector import start_chaos_engine
from services.ingress_gateway.crypto.verifier import Ed25519Verifier
from services.ingress_gateway.filters.kinematics import KinematicFilter
from services.ingress_gateway.filters.replay_guard import ReplayGuard

REPO_ROOT: Path = Path(__file__).resolve().parents[3]
P95_LATENCY_BUDGET_MS: float = 0.5


def _canonical_frame_bytes(frame: TelemetryFrame) -> bytes:
    """Serialize TelemetryFrame excluding signature into deterministic UTF-8 JSON."""
    payload = frame.model_dump(exclude={"signature"})
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _build_signed_frame(signing_key: SigningKey, sequence_id: int) -> TelemetryFrame:
    """Construct a valid TelemetryFrame signed with an ephemeral Ed25519 key."""
    unsigned = TelemetryFrame(
        drone_id="uav-smoke-01",
        sequence_id=sequence_id,
        timestamp_utc_ns=1_700_000_000_000_000_000 + sequence_id * 20_000_000,
        position=Coordinates(latitude=12.9716, longitude=77.5946, altitude_msl=920.0),
        velocity=Vector3D(x=1.5, y=0.0, z=0.0),
        signature="",
    )
    sig_hex = signing_key.sign(_canonical_frame_bytes(unsigned)).signature.hex()
    return unsigned.model_copy(update={"signature": sig_hex})


def test_isolated_subprocess_imports_under_container_env() -> None:
    """Verify gateway modules import cleanly with the exact Dockerfile ENV flags."""
    env = os.environ.copy()
    env.update(
        {
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONSAFEPATH": "1",
            "PYTHONNOUSERSITE": "1",
            "MAVLINK20": "1",
            "PYTHONPATH": str(REPO_ROOT),
        }
    )
    check_code = (
        "import pydantic, pymavlink.mavutil, pymavlink.dialects.v20.ardupilotmega, "
        "pymavlink.dialects.v20.common, cryptography, nacl, contracts.telemetry_frame, "
        "infra.scripts.chaos_injector, services.ingress_gateway.crypto.verifier, "
        "services.ingress_gateway.filters.kinematics, "
        "services.ingress_gateway.filters.replay_guard; print('OK')"
    )
    result = subprocess.run(
        [sys.executable, "-c", check_code],
        env=env,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, f"Isolated import failed: {result.stderr}"
    assert result.stdout.strip() == "OK"


def test_telemetry_frame_schema_roundtrip_and_fail_closed() -> None:
    signing_key = SigningKey.generate()
    frame = _build_signed_frame(signing_key, sequence_id=42)
    restored = TelemetryFrame.model_validate_json(frame.model_dump_json())
    assert restored == frame

    invalid_cases: list[dict[str, object]] = [
        {"latitude": 95.0, "longitude": 77.5, "altitude_msl": 100.0},
        {"latitude": -91.0, "longitude": 77.5, "altitude_msl": 100.0},
        {"latitude": 12.9, "longitude": 181.0, "altitude_msl": 100.0},
    ]
    for coords in invalid_cases:
        try:
            Coordinates.model_validate(coords)
        except ValidationError:
            continue
        raise AssertionError(f"Out-of-range coordinates must fail closed: {coords}")

    try:
        TelemetryFrame(
            drone_id="uav-smoke-01",
            sequence_id=-1,
            timestamp_utc_ns=1,
            position=Coordinates(latitude=12.9, longitude=77.5, altitude_msl=100.0),
            velocity=Vector3D(x=0.0, y=0.0, z=0.0),
            signature="00",
        )
    except ValidationError:
        return
    raise AssertionError("Negative sequence_id must fail closed")


def test_pynacl_ed25519_verify_and_tamper_reject() -> None:
    signing_key = SigningKey.generate()
    other_key = SigningKey.generate()
    frame = _build_signed_frame(signing_key, sequence_id=7)
    canonical = _canonical_frame_bytes(frame)
    sig_bytes = bytes.fromhex(frame.signature)

    signing_key.verify_key.verify(canonical, sig_bytes)

    tampered = bytes([sig_bytes[0] ^ 0xFF]) + sig_bytes[1:]
    try:
        signing_key.verify_key.verify(canonical, tampered)
    except BadSignatureError:
        pass
    else:
        raise AssertionError("Tampered signature must be rejected")

    try:
        other_key.verify_key.verify(canonical, sig_bytes)
    except BadSignatureError:
        return
    raise AssertionError("Wrong public key must be rejected")


def test_cryptography_ed25519_verify_and_tamper_reject() -> None:
    private_key = Ed25519PrivateKey.generate()
    payload = b"tomos-swarm-sec-runtime-check"
    signature = private_key.sign(payload)
    private_key.public_key().verify(signature, payload)

    tampered = bytes([signature[0] ^ 0x01]) + signature[1:]
    try:
        private_key.public_key().verify(tampered, payload)
    except InvalidSignature:
        return
    raise AssertionError("Tampered cryptography signature must be rejected")


def test_mavlink_v2_ardupilotmega_roundtrip() -> None:
    writer = ardupilotmega.MAVLink(None)
    parser = ardupilotmega.MAVLink(None)

    heartbeat_bytes = writer.heartbeat_encode(2, 3, 0, 0, 4).pack(writer)
    hb_msgs = parser.parse_buffer(heartbeat_bytes)
    assert hb_msgs is not None and len(hb_msgs) == 1
    assert hb_msgs[0].get_type() == "HEARTBEAT"

    pos_bytes = writer.global_position_int_encode(
        1000,
        129716000,
        775946000,
        920000,
        50000,
        150,
        0,
        0,
        18000,
    ).pack(writer)
    pos_msgs = parser.parse_buffer(pos_bytes)
    assert pos_msgs is not None and len(pos_msgs) == 1
    assert pos_msgs[0].get_type() == "GLOBAL_POSITION_INT"
    assert pos_msgs[0].lat == 129716000


def test_gateway_class_hooks_available() -> None:
    assert callable(start_chaos_engine)
    verifier = Ed25519Verifier(public_key_hex="00" * 32)
    assert verifier.public_key == "00" * 32
    assert isinstance(KinematicFilter(), KinematicFilter)
    assert isinstance(ReplayGuard(), ReplayGuard)


def test_p95_frame_validation_and_ed25519_under_budget() -> None:
    """Confirm serialize + Pydantic validate + Ed25519 verify stays < 0.5 ms p95."""
    signing_key = SigningKey.generate()
    verify_key = signing_key.verify_key
    sample = _build_signed_frame(signing_key, sequence_id=1)
    sample_json = sample.model_dump_json()

    latencies_ms: list[float] = []
    for _ in range(200):
        t0 = time.perf_counter_ns()
        parsed = TelemetryFrame.model_validate_json(sample_json)
        verify_key.verify(_canonical_frame_bytes(parsed), bytes.fromhex(parsed.signature))
        elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        latencies_ms.append(elapsed_ms)

    latencies_ms.sort()
    p95_ms = latencies_ms[int(len(latencies_ms) * 0.95) - 1]
    assert p95_ms < P95_LATENCY_BUDGET_MS, (
        f"p95 frame validation + verify latency {p95_ms:.3f} ms exceeded "
        f"{P95_LATENCY_BUDGET_MS:.3f} ms budget"
    )
