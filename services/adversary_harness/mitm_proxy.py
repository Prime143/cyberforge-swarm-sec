"""Lab-only Red-Team UDP MITM adversary harness for Project Swarm-Sec (DO-326A).

SECURITY NOTICE:
This module is strictly restricted to isolated loopback-only lab testing
(localhost / 127.0.0.0/8 / ::1) against the Swarm-Sec ingress gateway. It
performs zero outbound network calls and rejects all non-loopback target
addresses at initialization time.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import math
from collections import OrderedDict, deque
from typing import Final

from pydantic import ValidationError

from contracts.telemetry_frame import TelemetryFrame

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

DEFAULT_LAB_HOST: Final[str] = "127.0.0.1"
DEFAULT_LAB_PORT: Final[int] = 14550
DEFAULT_LATITUDE_DRIFT_DEG: Final[float] = 0.005
DEFAULT_REPLAY_BUFFER_SIZE: Final[int] = 128
DEFAULT_MAX_TRACKED_DRONES: Final[int] = 1_024
DEFAULT_MAX_FRAME_BYTES: Final[int] = 65_536

_MIN_PORT: Final[int] = 1
_MAX_PORT: Final[int] = 65_535
_MIN_LATITUDE: Final[float] = -90.0
_MAX_LATITUDE: Final[float] = 90.0
_FORGED_SIGNATURE_HEX: Final[str] = "de" * 64
_ED25519_SIG_HEX_LEN: Final[int] = 128

_FUZZ_CORPUS: Final[tuple[bytes, ...]] = (
    b"",
    b"\xff\xfe\x80\x81",
    b"{truncated-json",
    b"[]",
    (
        b'{"drone_id":"DRONE-FUZZ","sequence_id":-1,"timestamp_utc_ns":1000,'
        b'"position":{"latitude":18.5204,"longitude":73.8567,"altitude_msl":100.0},'
        b'"velocity":{"x":0.0,"y":0.0,"z":0.0},"signature":"'
        + b"00" * 64
        + b'"}'
    ),
    (
        b'{"drone_id":"DRONE-FUZZ","sequence_id":1,"timestamp_utc_ns":1000,'
        b'"position":{"latitude":95.0,"longitude":73.8567,"altitude_msl":100.0},'
        b'"velocity":{"x":0.0,"y":0.0,"z":0.0},"signature":"'
        + b"00" * 64
        + b'"}'
    ),
    (
        b'{"drone_id":"DRONE-FUZZ","sequence_id":1,"timestamp_utc_ns":1000,'
        b'"position":{"latitude":NaN,"longitude":73.8567,"altitude_msl":100.0},'
        b'"velocity":{"x":0.0,"y":0.0,"z":0.0},"signature":"'
        + b"00" * 64
        + b'"}'
    ),
    (
        b'{"drone_id":"DRONE-FUZZ","sequence_id":1,"timestamp_utc_ns":1000,'
        b'"position":{"latitude":Infinity,"longitude":73.8567,"altitude_msl":100.0},'
        b'"velocity":{"x":0.0,"y":0.0,"z":0.0},"signature":"'
        + b"00" * 64
        + b'"}'
    ),
    (
        b'{"drone_id":"   ","sequence_id":1,"timestamp_utc_ns":1000,'
        b'"position":{"latitude":18.5204,"longitude":73.8567,"altitude_msl":100.0},'
        b'"velocity":{"x":0.0,"y":0.0,"z":0.0},"signature":"'
        + b"00" * 64
        + b'"}'
    ),
    b"A" * (DEFAULT_MAX_FRAME_BYTES + 1),
)


def _validate_lab_target(target_ip: str, target_port: int) -> tuple[str, int]:
    """Allow only localhost or literal loopback addresses (127.0.0.0/8, ::1)."""
    if not isinstance(target_ip, str):
        raise TypeError("target_ip must be a string")
    host = target_ip.strip()
    if not host:
        raise ValueError("target_ip must not be empty")

    if isinstance(target_port, bool) or not isinstance(target_port, int):
        raise TypeError("target_port must be an integer")
    if target_port < _MIN_PORT or target_port > _MAX_PORT:
        raise ValueError(f"target_port must be between {_MIN_PORT} and {_MAX_PORT}")

    if host.lower() == "localhost":
        return ("localhost", target_port)

    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(
            "target_ip must be 'localhost' or a literal loopback IP address"
        ) from exc

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        raise ValueError(
            f"Refusing IPv4-mapped IPv6 target address '{host}'; only localhost/loopback allowed"
        )

    if not ip.is_loopback:
        raise ValueError(
            f"Refusing non-loopback target address '{host}'; only localhost/loopback allowed"
        )

    return (str(ip), target_port)


def _serialize_frame(frame: TelemetryFrame) -> bytes:
    """Serialize a TelemetryFrame to compact deterministic UTF-8 JSON bytes."""
    return json.dumps(
        frame.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _is_valid_frame_values(frame: TelemetryFrame) -> bool:
    """Verify non-empty drone_id, non-negative non-bool ints, and finite floats."""
    if not frame.drone_id.strip():
        return False
    if isinstance(frame.sequence_id, bool) or frame.sequence_id < 0:
        return False
    if isinstance(frame.timestamp_utc_ns, bool) or frame.timestamp_utc_ns < 0:
        return False
    try:
        return (
            math.isfinite(frame.position.latitude)
            and math.isfinite(frame.position.longitude)
            and math.isfinite(frame.position.altitude_msl)
            and math.isfinite(frame.velocity.x)
            and math.isfinite(frame.velocity.y)
            and math.isfinite(frame.velocity.z)
        )
    except OverflowError:
        return False


def _forge_signature_hex(original_signature: str) -> str:
    """Produce a deterministic 64-byte hex signature guaranteed to differ from the original."""
    sig = original_signature.strip().lower()
    if len(sig) == _ED25519_SIG_HEX_LEN:
        try:
            raw = bytearray.fromhex(sig)
            raw[0] ^= 0xFF
            return raw.hex()
        except ValueError:
            pass
    return _FORGED_SIGNATURE_HEX


class AdversaryProxy:
    """Deterministic, fail-safe red-team telemetry tamper harness for isolated lab testing."""

    def __init__(
        self,
        target_ip: str = DEFAULT_LAB_HOST,
        target_port: int = DEFAULT_LAB_PORT,
        *,
        replay_buffer_size: int = DEFAULT_REPLAY_BUFFER_SIZE,
        max_tracked_drones: int = DEFAULT_MAX_TRACKED_DRONES,
        max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES,
    ) -> None:
        self.target: tuple[str, int] = _validate_lab_target(target_ip, target_port)

        if isinstance(replay_buffer_size, bool) or replay_buffer_size < 1:
            raise ValueError("replay_buffer_size must be a positive integer")
        if isinstance(max_tracked_drones, bool) or max_tracked_drones < 1:
            raise ValueError("max_tracked_drones must be a positive integer")
        if isinstance(max_frame_bytes, bool) or max_frame_bytes < 1:
            raise ValueError("max_frame_bytes must be a positive integer")

        self.replay_buffer_size: int = replay_buffer_size
        self.max_tracked_drones: int = max_tracked_drones
        self.max_frame_bytes: int = max_frame_bytes
        self._replay_buffers: OrderedDict[str, deque[bytes]] = OrderedDict()

    def _parse_frame(self, raw_frame_bytes: bytes) -> TelemetryFrame | None:
        """Fail-closed UTF-8 JSON parser matching the frozen TelemetryFrame contract."""
        if not isinstance(raw_frame_bytes, (bytes, bytearray)):
            logger.warning("AdversaryProxy dropped non-bytes frame input")
            return None

        payload_len = len(raw_frame_bytes)
        if payload_len == 0 or payload_len > self.max_frame_bytes:
            logger.warning(
                "AdversaryProxy dropped frame outside allowed byte length: size=%d max=%d",
                payload_len,
                self.max_frame_bytes,
            )
            return None

        try:
            decoded = bytes(raw_frame_bytes).decode("utf-8")
            frame = TelemetryFrame.model_validate_json(decoded)
        except (UnicodeDecodeError, ValidationError, ValueError, TypeError):
            logger.warning(
                "AdversaryProxy dropped malformed telemetry bytes: size=%d",
                payload_len,
            )
            return None

        if not _is_valid_frame_values(frame):
            logger.warning("AdversaryProxy dropped frame with invalid or non-finite values")
            return None

        return frame

    def intercept_and_tamper(self, raw_frame_bytes: bytes) -> bytes:
        """Apply the default +0.005 deg stealth latitude spoof without modifying signature.

        Returns empty bytes (b"") on malformed, oversized, or non-finite input without raising.
        """
        logger.warning("Intercepting live telemetry stream...")
        return self.spoof_latitude(raw_frame_bytes, drift_deg=DEFAULT_LATITUDE_DRIFT_DEG)

    def spoof_latitude(
        self,
        raw_frame_bytes: bytes,
        drift_deg: float = DEFAULT_LATITUDE_DRIFT_DEG,
    ) -> bytes:
        """Vector 1: Inject deterministic latitude drift (default +0.005 deg)."""
        if isinstance(drift_deg, bool) or not isinstance(drift_deg, (int, float)):
            logger.warning("AdversaryProxy rejected non-numeric drift_deg")
            return b""
        if not math.isfinite(drift_deg):
            logger.warning("AdversaryProxy rejected non-finite drift_deg")
            return b""

        frame = self._parse_frame(raw_frame_bytes)
        if frame is None:
            return b""

        spoofed_lat = max(_MIN_LATITUDE, min(_MAX_LATITUDE, frame.position.latitude + drift_deg))
        tampered = frame.model_copy(
            update={"position": frame.position.model_copy(update={"latitude": spoofed_lat})}
        )
        return _serialize_frame(tampered)

    def tamper_signature(
        self,
        raw_frame_bytes: bytes,
        *,
        unsigned: bool = False,
    ) -> bytes:
        """Vector 2: Strip signature (unsigned=True) or forge an invalid Ed25519 hex signature."""
        frame = self._parse_frame(raw_frame_bytes)
        if frame is None:
            return b""

        new_sig = "" if unsigned else _forge_signature_hex(frame.signature)
        tampered = frame.model_copy(update={"signature": new_sig})
        return _serialize_frame(tampered)

    def capture_frame(self, raw_frame_bytes: bytes) -> bool:
        """Vector 3 (capture): Store a valid frame in O(1) bounded per-drone replay memory."""
        frame = self._parse_frame(raw_frame_bytes)
        if frame is None:
            return False

        drone_id = frame.drone_id.strip()
        canonical_bytes = _serialize_frame(frame)
        buffer = self._replay_buffers.get(drone_id)
        if buffer is None:
            if len(self._replay_buffers) >= self.max_tracked_drones:
                self._replay_buffers.popitem(last=False)
            buffer = deque(maxlen=self.replay_buffer_size)
            self._replay_buffers[drone_id] = buffer
        else:
            self._replay_buffers.move_to_end(drone_id)

        buffer.append(canonical_bytes)
        return True

    def replay_frame(self, drone_id: str, *, oldest: bool = False) -> bytes:
        """Vector 3 (replay): Return captured frame bytes in O(1) for replay injection tests."""
        if not isinstance(drone_id, str):
            return b""
        key = drone_id.strip()
        if not key:
            return b""

        buffer = self._replay_buffers.get(key)
        if not buffer:
            return b""

        self._replay_buffers.move_to_end(key)
        return buffer[0] if oldest else buffer[-1]

    def generate_fuzz_payload(self, case_index: int = 0) -> bytes:
        """Vector 4: Return a deterministic malformed payload from the built-in fuzz corpus."""
        if isinstance(case_index, bool) or not isinstance(case_index, int):
            return _FUZZ_CORPUS[0]
        return _FUZZ_CORPUS[case_index % len(_FUZZ_CORPUS)]

    @staticmethod
    def fuzz_corpus_size() -> int:
        """Return the number of deterministic malformed fuzz test cases."""
        return len(_FUZZ_CORPUS)


if __name__ == "__main__":
    print("Swarm-Sec Adversary Harness armed (loopback-only lab mode). Ready to intercept...")
