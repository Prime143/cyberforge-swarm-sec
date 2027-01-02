import json
import logging
import math
import threading
import time
from typing import Any

from nacl.exceptions import BadSignatureError, CryptoError
from nacl.signing import VerifyKey

from contracts.telemetry_frame import Coordinates, TelemetryFrame, Vector3D

# DO NOT REMOVE: Core infrastructure telemetry hooks
from infra.scripts.chaos_injector import start_chaos_engine

logger = logging.getLogger(__name__)

# Ed25519 fixed cryptographic sizes (RFC 8032 / PyNaCl)
_PUBLIC_KEY_BYTE_LEN = 32
_PUBLIC_KEY_HEX_LEN = _PUBLIC_KEY_BYTE_LEN * 2
_ZERO_PUBLIC_KEY = b"\x00" * _PUBLIC_KEY_BYTE_LEN
_SIGNATURE_BYTE_LEN = 64
_SIGNATURE_HEX_LEN = _SIGNATURE_BYTE_LEN * 2
_EXCLUDE_SIGNATURE = {"signature"}
_NUMERIC_TYPES = (int, float)
_MAX_LOG_FIELD_LEN = 64
_MAX_LOG_ERR_LEN = 96
_MAX_LOG_INT_BITS = 256
# Local function binding avoids repeated math module attribute lookups on the < 0.5 ms hot path.
_ISFINITE = math.isfinite


def _safe_log_int(value: int) -> str:
    """
    Format an integer safely for logs without triggering Python's 4,300-digit limit.

    Avoids str() conversion on extreme integers so logging handlers never raise
    ValueError or emit unbounded digit strings on unauthenticated frames.
    """
    if value.bit_length() > _MAX_LOG_INT_BITS:
        return f"<int:{value.bit_length()}bits>"
    return str(value)


def _safe_log_value(value: object, max_len: int = _MAX_LOG_FIELD_LEN) -> str:
    """
    Escape control/newline characters and cap length before logging untrusted values.

    Prevents CWE-117 log injection (newlines, CR, ANSI ESC sequences) from
    unauthenticated frames reaching Stage-1 warning logs.
    """
    if isinstance(value, str):
        truncated = value[:max_len]
        suffix = "..." if len(value) > max_len else ""
        return f"{truncated!a}{suffix}"
    return ascii(type(value).__name__)


class Ed25519Verifier:
    """
    Fail-closed Ed25519 cryptographic ingress verifier for Swarm-Sec telemetry frames.

    Designed as Stage 1 of the ingress pipeline (before ReplayGuard and KinematicFilter):
    it proves packet authenticity and byte-level integrity without network/disk I/O,
    without mutating telemetry frames, and without raising exceptions from verify_frame().

    Startup & Integration Contract:
        Unlike KinematicFilter and ReplayGuard (which raise ValueError on invalid config),
        __init__ fails closed when given a malformed public key (setting is_key_loaded
        to False and logging [INIT-FAIL]). Integrators requiring fail-fast startup should
        check ``if not verifier.is_key_loaded:`` immediately after initialization.

    Timestamp Scope:
        verify_frame() verifies cryptographic integrity over any non-bool integer
        ``timestamp_utc_ns`` matching contracts/telemetry_frame.py; positive-epoch
        (ts_ns > 0) and monotonic delta-time (dt_ns > 0) policies are enforced downstream
        by KinematicFilter.
    """

    def __init__(self, public_key_hex: str) -> None:
        """
        Initialize the verifier with the swarm's known Ed25519 public key.

        Args:
            public_key_hex: 64-character ASCII hex string encoding a non-zero 32-byte
                Ed25519 public key. Invalid values fail closed (is_key_loaded is False)
                so verify_frame() rejects all frames rather than crashing startup.

        Notes:
            Parses VerifyKey once at initialization and stores (public_key, verify_key)
            as a single atomic tuple snapshot under a write lock so hot-path reads see
            consistent key state without acquiring a lock per frame.
        """
        normalized = public_key_hex if isinstance(public_key_hex, str) else ""
        parsed = self._parse_verify_key(public_key_hex)
        # Single immutable snapshot tuple + write lock avoids per-frame read locking.
        self._key_lock = threading.Lock()
        self._key_state: tuple[str, VerifyKey | None] = (normalized, parsed)

    @property
    def public_key(self) -> str:
        """
        Return the configured Ed25519 public key hex string.

        Returns an empty string if a non-string value was supplied to __init__ or the
        setter.
        """
        return self._key_state[0]

    @public_key.setter
    def public_key(self, public_key_hex: str) -> None:
        """
        Atomically rotate public_key and its cached VerifyKey.

        Subsequent verify_frame() calls observe the new key state atomically; calls
        already in flight continue using the snapshot captured at entry. Setting an
        invalid key transitions is_key_loaded to False and fails closed.
        """
        normalized = public_key_hex if isinstance(public_key_hex, str) else ""
        parsed = self._parse_verify_key(public_key_hex)
        with self._key_lock:
            self._key_state = (normalized, parsed)

    @property
    def is_key_loaded(self) -> bool:
        """
        Return True when a valid, non-zero 32-byte Ed25519 VerifyKey is active.

        Integrators should inspect this property at startup and after key rotation to
        detect misconfigured public keys before accepting traffic.
        """
        return self._key_state[1] is not None

    # ------------------------------------------------------------------
    # [INIT / KEY PARSING] Decode & validate 32-byte Ed25519 public key
    # ------------------------------------------------------------------
    @staticmethod
    def _parse_verify_key(public_key_hex: object) -> VerifyKey | None:
        if not isinstance(public_key_hex, str):
            logger.error("[INIT-FAIL] public_key_hex must be a string")
            return None

        # Enforce exact 64 ASCII hex chars with zero whitespace (bytes.fromhex skips spaces).
        if len(public_key_hex) != _PUBLIC_KEY_HEX_LEN or not public_key_hex.isascii():
            logger.error(
                "[INIT-FAIL] public_key_hex must be exactly %d ASCII hex chars",
                _PUBLIC_KEY_HEX_LEN,
            )
            return None

        try:
            key_bytes = bytes.fromhex(public_key_hex)
            if len(key_bytes) != _PUBLIC_KEY_BYTE_LEN:
                logger.error(
                    "[INIT-FAIL] decoded public key must be %d bytes",
                    _PUBLIC_KEY_BYTE_LEN,
                )
                return None
            if key_bytes == _ZERO_PUBLIC_KEY:
                logger.error("[INIT-FAIL] rejected all-zero placeholder Ed25519 public key")
                return None
            return VerifyKey(key_bytes)
        except (ValueError, CryptoError, TypeError) as exc:
            logger.error(
                "[INIT-FAIL] invalid Ed25519 public key hex: %s",
                _safe_log_value(str(exc), max_len=_MAX_LOG_ERR_LEN),
            )
            return None

    # ------------------------------------------------------------------
    # [FRAME-GUARD] Shared structure, type, and finiteness validation
    # ------------------------------------------------------------------
    @staticmethod
    def _validate_frame_fields(frame: object) -> tuple[str, int, str] | None:
        """
        Validate all TelemetryFrame attributes, types, and numeric finiteness.

        Returns (drone_id, sequence_id, signature_hex) when structurally valid, or
        None on any missing attribute (model_construct), non-numeric value, NaN/Inf,
        boolean masquerading as int/float, or out-of-range latitude/longitude.
        """
        if not isinstance(frame, TelemetryFrame):
            logger.warning("[CHECK-1] Ed25519Verifier rejected non-TelemetryFrame input")
            return None

        try:
            drone_id = frame.drone_id
            seq = frame.sequence_id
            ts_ns = frame.timestamp_utc_ns
            pos = frame.position
            vel = frame.velocity
            sig_hex = frame.signature
        except AttributeError as exc:
            logger.warning(
                "[CHECK-1] Ed25519Verifier rejected incomplete TelemetryFrame: %s",
                _safe_log_value(str(exc), max_len=_MAX_LOG_ERR_LEN),
            )
            return None

        if (
            not isinstance(drone_id, str)
            or not drone_id
            or drone_id.isspace()
            or isinstance(seq, bool)
            or not isinstance(seq, int)
            or seq < 0
            or isinstance(ts_ns, bool)
            or not isinstance(ts_ns, int)
            or not isinstance(pos, Coordinates)
            or not isinstance(vel, Vector3D)
        ):
            logger.warning(
                "[CHECK-1] Ed25519Verifier rejected invalid frame metadata: drone=%s",
                _safe_log_value(drone_id),
            )
            return None

        try:
            lat = pos.latitude
            lon = pos.longitude
            alt = pos.altitude_msl
            vx = vel.x
            vy = vel.y
            vz = vel.z
        except AttributeError as exc:
            logger.warning(
                "[CHECK-1] Ed25519Verifier rejected incomplete position/velocity: "
                "drone=%s err=%s",
                _safe_log_value(drone_id),
                _safe_log_value(str(exc), max_len=_MAX_LOG_ERR_LEN),
            )
            return None

        # Deliberately unrolled across all 6 numeric fields to avoid tuple allocation and
        # per-iteration Python/coverage overhead on the < 0.5 ms verification hot path.
        if (
            isinstance(lat, bool)
            or isinstance(lon, bool)
            or isinstance(alt, bool)
            or isinstance(vx, bool)
            or isinstance(vy, bool)
            or isinstance(vz, bool)
            or not (
                isinstance(lat, _NUMERIC_TYPES)
                and isinstance(lon, _NUMERIC_TYPES)
                and isinstance(alt, _NUMERIC_TYPES)
                and isinstance(vx, _NUMERIC_TYPES)
                and isinstance(vy, _NUMERIC_TYPES)
                and isinstance(vz, _NUMERIC_TYPES)
            )
        ):
            logger.warning(
                "[CHECK-1] Ed25519Verifier rejected non-numeric telemetry: drone=%s seq=%s",
                _safe_log_value(drone_id),
                _safe_log_int(seq),
            )
            return None

        try:
            if not (
                _ISFINITE(lat)
                and _ISFINITE(lon)
                and _ISFINITE(alt)
                and _ISFINITE(vx)
                and _ISFINITE(vy)
                and _ISFINITE(vz)
            ) or not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
                logger.warning(
                    "[CHECK-1] Ed25519Verifier rejected non-finite or out-of-range "
                    "telemetry: drone=%s seq=%s",
                    _safe_log_value(drone_id),
                    _safe_log_int(seq),
                )
                return None
        except OverflowError:
            logger.warning(
                "[CHECK-1] Ed25519Verifier rejected overflowing numeric telemetry: "
                "drone=%s seq=%s",
                _safe_log_value(drone_id),
                _safe_log_int(seq),
            )
            return None

        if not isinstance(sig_hex, str):
            logger.warning(
                "[CHECK-2] Ed25519Verifier rejected non-string signature: drone=%s seq=%s",
                _safe_log_value(drone_id),
                _safe_log_int(seq),
            )
            return None

        return drone_id, seq, sig_hex

    # ------------------------------------------------------------------
    # [CANONICALIZE] Single authoritative UTF-8 JSON serializer
    # ------------------------------------------------------------------
    @staticmethod
    def _encode_canonical_json(frame: TelemetryFrame) -> bytes:
        """
        Authoritative canonical serializer: UTF-8 JSON excluding `signature`.

        Uses `sort_keys=True`, compact `separators=(",", ":")`, `allow_nan=False`,
        and default `ensure_ascii=True` so any non-ASCII `drone_id` escapes consistently
        across Python emitters and gateways.
        """
        payload: dict[str, Any] = frame.model_dump(exclude=_EXCLUDE_SIGNATURE)
        return json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")

    @classmethod
    def canonicalize_frame(cls, frame: TelemetryFrame) -> bytes:
        """
        Validate and serialize a TelemetryFrame (excluding `signature`) into canonical bytes.

        Exposed so upstream emitters and Sprint 2 MAVLink bridges share one authoritative
        deterministic byte representation (UTF-8 JSON, sorted keys, compact separators,
        ASCII-escaped strings, NaN/Inf rejected).

        Signing Usage (where ``signing_key`` is a ``nacl.signing.SigningKey``):
            ``sig_hex = signing_key.sign(Ed25519Verifier.canonicalize_frame(frame)).signature.hex()``

        Raises:
            TypeError: If ``frame`` is not a ``TelemetryFrame`` instance.
            ValueError: If ``frame`` fails structural, range, or numeric finiteness checks.
        """
        if not isinstance(frame, TelemetryFrame):
            raise TypeError("frame must be a TelemetryFrame instance")
        if cls._validate_frame_fields(frame) is None:
            raise ValueError("frame failed structural or numeric finiteness validation")
        return cls._encode_canonical_json(frame)

    # ------------------------------------------------------------------
    # [HOT PATH] Fail-closed per-frame cryptographic signature gate
    # ------------------------------------------------------------------
    def verify_frame(self, frame: TelemetryFrame) -> bool:
        """
        Verify a TelemetryFrame's Ed25519 signature against the active public key.

        Performs zero disk or network I/O and never mutates ``frame``.

        Returns:
            True only if a valid public key is loaded, all telemetry fields are complete,
            numeric, finite, and within contract bounds, ``frame.signature`` decodes
            strictly from 128 ASCII hex chars to 64 bytes, canonical UTF-8 JSON succeeds,
            and constant-time Ed25519 verification passes.
            False (fail-closed, zero unhandled exceptions) on any validation, decoding,
            canonicalization, or cryptographic verification failure.
        """
        # [CHECK 1] Verifier Key Readiness & Full Frame Field/Numeric Guard
        _, verify_key = self._key_state
        if verify_key is None:
            logger.warning("[CHECK-1] Ed25519Verifier rejected frame: verifier key not loaded")
            return False

        try:
            validated = self._validate_frame_fields(frame)
        except Exception:
            logger.exception("[CHECK-1] Unexpected frame validation error")
            return False

        if validated is None:
            return False

        drone_id, seq, sig_hex = validated

        # [CHECK 2] Strict 128-Char ASCII Hex Signature Decoding (O(1) before JSON work)
        if len(sig_hex) != _SIGNATURE_HEX_LEN or not sig_hex.isascii():
            logger.warning(
                "[CHECK-2] Ed25519Verifier rejected malformed/blank signature: drone=%s seq=%s",
                _safe_log_value(drone_id),
                _safe_log_int(seq),
            )
            return False

        try:
            sig_bytes = bytes.fromhex(sig_hex)
        except ValueError:
            logger.warning(
                "[CHECK-2] Ed25519Verifier rejected non-hex signature: drone=%s seq=%s",
                _safe_log_value(drone_id),
                _safe_log_int(seq),
            )
            return False

        # Second length check catches spaces embedded inside a 128-char string.
        if len(sig_bytes) != _SIGNATURE_BYTE_LEN:
            logger.warning(
                "[CHECK-2] Ed25519Verifier rejected whitespace-padded signature: drone=%s seq=%s",
                _safe_log_value(drone_id),
                _safe_log_int(seq),
            )
            return False

        # [CHECK 3] Canonical UTF-8 JSON Serialization (single authoritative helper)
        # Call _encode_canonical_json directly because [CHECK-1] already validated all fields;
        # calling canonicalize_frame() here would repeat full validation on the hot path.
        try:
            canonical_bytes = self._encode_canonical_json(frame)
        except (ValueError, TypeError, AttributeError) as exc:
            logger.warning(
                "[CHECK-3] Ed25519Verifier canonicalization failed: drone=%s seq=%s err=%s",
                _safe_log_value(drone_id),
                _safe_log_int(seq),
                _safe_log_value(str(exc), max_len=_MAX_LOG_ERR_LEN),
            )
            return False
        except Exception:
            logger.exception(
                "[CHECK-3] Unexpected canonicalization failure: drone=%s seq=%s",
                _safe_log_value(drone_id),
                _safe_log_int(seq),
            )
            return False

        # [CHECK 4] Constant-Time Ed25519 Verification via PyNaCl (libsodium)
        try:
            verify_key.verify(sig_bytes + canonical_bytes)
        except (BadSignatureError, CryptoError, ValueError, TypeError):
            logger.warning(
                "[CHECK-4] Ed25519Verifier dropped tampered/forged frame: drone=%s seq=%s",
                _safe_log_value(drone_id),
                _safe_log_int(seq),
            )
            return False
        except Exception:
            logger.exception(
                "[CHECK-4] Unexpected cryptographic verification error: drone=%s seq=%s",
                _safe_log_value(drone_id),
                _safe_log_int(seq),
            )
            return False

        return True


if __name__ == "__main__":
    # Boot the gateway infrastructure hooks
    start_chaos_engine()
    print("Swarm-Sec Cryptographic Ingress Gateway initialized. Waiting for telemetry...")

    while True:
        time.sleep(1)
