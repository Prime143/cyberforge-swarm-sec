"""
Project Swarm-Sec — Telemetry Emitter (Tasks 1 & 2: 3D Waypoints, Ed25519 Signing & UDP).

Generates physically valid TelemetryFrame sequences along 3D GPS waypoints, signs each
frame deterministically using PyNaCl Ed25519 over canonical UTF-8 JSON (excluding
signature), and provides an optional fail-closed loopback UDP dispatcher.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import math
import re
import socket
import time
import uuid
from dataclasses import dataclass
from typing import Any, Self

from nacl.signing import SigningKey

from contracts.telemetry_frame import Coordinates, TelemetryFrame, Vector3D

logger = logging.getLogger(__name__)

_METERS_PER_DEGREE_LAT = 111_320.0
_NANOSECONDS_PER_SECOND = 1_000_000_000
_MAX_DRONE_ID_LEN = 64
_MAX_WAYPOINTS = 10_000
_MAX_SEQUENCE_ID = (1 << 64) - 1
_MAX_TIMESTAMP_NS = 4_102_444_800_000_000_000  # 2100-01-01T00:00:00Z
_DEFAULT_MOCK_START_NS = 1_700_000_000_000_000_000
_MAX_UDP_PAYLOAD_BYTES = 65_507
_ED25519_SEED_BYTES = 32
_ED25519_SIG_HEX_RE = re.compile(r"^[0-9a-f]{128}$")
_INT16_MIN = -32_768
_INT16_MAX = 32_767
_INT32_MIN = -2_147_483_648
_INT32_MAX = 2_147_483_647


def _require_finite_real(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a finite number")
    try:
        val = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} overflowed float bounds") from exc
    if not math.isfinite(val):
        raise ValueError(f"{name} must be finite")
    return 0.0 if val == 0.0 else val


def _require_positive_finite(name: str, value: object) -> float:
    val = _require_finite_real(name, value)
    if val <= 0.0:
        raise ValueError(f"{name} must be greater than 0")
    return val


def _validate_coordinates(name: str, coord: object) -> Coordinates:
    if not isinstance(coord, Coordinates):
        raise TypeError(f"{name} must be a Coordinates instance")
    lat = _require_finite_real(f"{name}.latitude", coord.latitude)
    lon = _require_finite_real(f"{name}.longitude", coord.longitude)
    alt = _require_finite_real(f"{name}.altitude_msl", coord.altitude_msl)
    if lat < -90.0 or lat > 90.0:
        raise ValueError(f"{name}.latitude out of [-90, 90] bounds")
    if lon < -180.0 or lon > 180.0:
        raise ValueError(f"{name}.longitude out of [-180, 180] bounds")
    return Coordinates(latitude=lat, longitude=lon, altitude_msl=alt)


def _validate_vector(name: str, vec: object) -> Vector3D:
    if not isinstance(vec, Vector3D):
        raise TypeError(f"{name} must be a Vector3D instance")
    vx = _require_finite_real(f"{name}.x", vec.x)
    vy = _require_finite_real(f"{name}.y", vec.y)
    vz = _require_finite_real(f"{name}.z", vec.z)
    return Vector3D(x=vx, y=vy, z=vz)


def _validate_signature_hex(signature: object) -> str:
    if not isinstance(signature, str) or not _ED25519_SIG_HEX_RE.fullmatch(signature):
        raise ValueError("signature must be exactly 128 lowercase hexadecimal characters")
    return signature


def _coerce_signing_key(signing_key: SigningKey | bytes | str | None) -> SigningKey:
    if signing_key is None:
        return SigningKey.generate()
    if isinstance(signing_key, SigningKey):
        return signing_key
    if isinstance(signing_key, bytes):
        if len(signing_key) != _ED25519_SEED_BYTES:
            raise ValueError("Ed25519 seed bytes must be exactly 32 bytes")
        return SigningKey(signing_key)
    if isinstance(signing_key, str):
        clean_hex = signing_key.strip()
        if not re.fullmatch(r"[0-9a-fA-F]{64}", clean_hex):
            raise ValueError("Ed25519 seed hex must be exactly 64 hex characters")
        return SigningKey(bytes.fromhex(clean_hex))
    raise TypeError("signing_key must be SigningKey, 32-byte seed, 64-char hex str, or None")


def _displacement_3d_and_drop(prev: Coordinates, curr: Coordinates) -> tuple[float, float]:
    north_m = (curr.latitude - prev.latitude) * _METERS_PER_DEGREE_LAT
    dlon_deg = ((curr.longitude - prev.longitude + 180.0) % 360.0) - 180.0
    mid_lat_rad = math.radians((prev.latitude + curr.latitude) * 0.5)
    east_m = dlon_deg * _METERS_PER_DEGREE_LAT * math.cos(mid_lat_rad)
    alt_diff_m = curr.altitude_msl - prev.altitude_msl
    return math.hypot(north_m, east_m, alt_diff_m), prev.altitude_msl - curr.altitude_msl


def _canonical_dict_and_frame(frame: TelemetryFrame) -> tuple[dict[str, Any], TelemetryFrame]:
    """Validate and normalize a TelemetryFrame into canonical signable fields."""
    if not isinstance(frame, TelemetryFrame):
        raise TypeError("frame must be a TelemetryFrame instance")
    if not isinstance(frame.drone_id, str) or len(frame.drone_id) > _MAX_DRONE_ID_LEN * 4:
        raise ValueError("frame.drone_id must be a bounded string")
    clean_id = frame.drone_id.strip()
    if not clean_id or len(clean_id) > _MAX_DRONE_ID_LEN:
        raise ValueError("frame.drone_id must be 1..64 non-whitespace characters")
    if (
        isinstance(frame.sequence_id, bool)
        or not isinstance(frame.sequence_id, int)
        or frame.sequence_id < 0
        or frame.sequence_id > _MAX_SEQUENCE_ID
    ):
        raise ValueError("frame.sequence_id must be an integer in [0, 2**64 - 1]")
    if (
        isinstance(frame.timestamp_utc_ns, bool)
        or not isinstance(frame.timestamp_utc_ns, int)
        or frame.timestamp_utc_ns <= 0
        or frame.timestamp_utc_ns > _MAX_TIMESTAMP_NS
    ):
        raise ValueError("frame.timestamp_utc_ns must be a valid positive integer")

    pos = _validate_coordinates("frame.position", frame.position)
    vel = _validate_vector("frame.velocity", frame.velocity)

    normalized_frame = TelemetryFrame(
        drone_id=clean_id,
        sequence_id=frame.sequence_id,
        timestamp_utc_ns=frame.timestamp_utc_ns,
        position=pos,
        velocity=vel,
        signature=frame.signature if isinstance(frame.signature, str) else "",
    )
    payload: dict[str, Any] = {
        "drone_id": clean_id,
        "position": {
            "altitude_msl": pos.altitude_msl,
            "latitude": pos.latitude,
            "longitude": pos.longitude,
        },
        "sequence_id": frame.sequence_id,
        "timestamp_utc_ns": frame.timestamp_utc_ns,
        "velocity": {
            "x": vel.x,
            "y": vel.y,
            "z": vel.z,
        },
    }
    return payload, normalized_frame


def canonical_frame_payload(frame: TelemetryFrame) -> bytes:
    """
    Serialize TelemetryFrame deterministically (excluding signature) into UTF-8 JSON bytes.

    Matches Ed25519Verifier contract: sorted keys, compact (',', ':') separators,
    strict finite floats, stripped drone_id, and normalized zero signs.
    """
    payload, _ = _canonical_dict_and_frame(frame)
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return encoded.encode("utf-8")


def sign_telemetry_frame(
    frame: TelemetryFrame,
    signing_key: SigningKey | bytes | str,
) -> TelemetryFrame:
    """Return a normalized TelemetryFrame signed with Ed25519 over canonical payload bytes."""
    if signing_key is None:
        raise TypeError("signing_key is required to sign a telemetry frame")
    key = _coerce_signing_key(signing_key)
    payload, normalized = _canonical_dict_and_frame(frame)
    payload_bytes = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    sig_hex = key.sign(payload_bytes).signature.hex()
    return normalized.model_copy(update={"signature": sig_hex})


def _scale_bounded_int(name: str, value: float, factor: float, low: int, high: int) -> int:
    scaled = value * factor
    if not math.isfinite(scaled):
        raise ValueError(f"{name} overflowed finite integer scaling bounds")
    rounded = round(scaled)
    if rounded < low or rounded > high:
        raise ValueError(f"{name}={rounded} out of wire integer range [{low}, {high}]")
    return rounded


def to_mavlink_payload_dict(frame: TelemetryFrame) -> dict[str, Any]:
    """Convert a signed TelemetryFrame into MAVLink v2 GLOBAL_POSITION_INT-scaled fields."""
    _, norm = _canonical_dict_and_frame(frame)
    sig = _validate_signature_hex(norm.signature)
    return {
        "mavlink_msg": "GLOBAL_POSITION_INT",
        "drone_id": norm.drone_id,
        "sequence_id": norm.sequence_id,
        "time_boot_ms": (norm.timestamp_utc_ns // 1_000_000) & 0xFFFFFFFF,
        "lat": _scale_bounded_int("lat", norm.position.latitude, 1e7, _INT32_MIN, _INT32_MAX),
        "lon": _scale_bounded_int("lon", norm.position.longitude, 1e7, _INT32_MIN, _INT32_MAX),
        "alt": _scale_bounded_int(
            "alt", norm.position.altitude_msl, 1000.0, _INT32_MIN, _INT32_MAX
        ),
        "vx": _scale_bounded_int("vx", norm.velocity.x, 100.0, _INT16_MIN, _INT16_MAX),
        "vy": _scale_bounded_int("vy", norm.velocity.y, 100.0, _INT16_MIN, _INT16_MAX),
        "vz": _scale_bounded_int("vz", norm.velocity.z, 100.0, _INT16_MIN, _INT16_MAX),
        "signature": sig,
    }


class TelemetryUdpSender:
    """Optional fail-closed UDP telemetry dispatcher (loopback-only by default)."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 14550,
        allow_non_loopback: bool = False,
    ) -> None:
        if not isinstance(allow_non_loopback, bool):
            raise TypeError("allow_non_loopback must be a bool")
        if not isinstance(host, str):
            raise TypeError("host must be a string")
        clean_host = host.strip()
        if not clean_host or len(clean_host) > 253:
            raise ValueError("host must be a valid hostname or IP")
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            raise ValueError("port must be an integer in [1, 65535]")

        try:
            direct_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = (
                ipaddress.ip_address(clean_host)
            )
        except ValueError:
            direct_ip = None

        if direct_ip is not None:
            if not allow_non_loopback and not direct_ip.is_loopback:
                raise ValueError("Non-loopback UDP IP blocked unless allow_non_loopback=True")
            resolved_ip = str(direct_ip)
            family = socket.AF_INET6 if direct_ip.version == 6 else socket.AF_INET
        else:
            if not allow_non_loopback and clean_host.lower() != "localhost":
                raise ValueError("Hostname UDP target blocked unless allow_non_loopback=True")
            try:
                infos = socket.getaddrinfo(clean_host, port, type=socket.SOCK_DGRAM)
            except OSError as exc:
                raise ValueError(f"Unable to resolve UDP host {clean_host!r}") from exc
            if not infos:
                raise ValueError(f"No UDP address records resolved for {clean_host!r}")
            for info in infos:
                addr_ip = ipaddress.ip_address(str(info[4][0]).split("%", 1)[0])
                if not allow_non_loopback and not addr_ip.is_loopback:
                    raise ValueError("Resolved non-loopback UDP target blocked")
            # Prefer IPv4 loopback when available for localhost compatibility, else first resolved
            chosen = next((i for i in infos if i[0] == socket.AF_INET), infos[0])
            family = socket.AF_INET6 if chosen[0] == socket.AF_INET6 else socket.AF_INET
            resolved_ip = str(chosen[4][0]).split("%", 1)[0]

        self.host = clean_host
        self.target_ip = resolved_ip
        self.port = port
        self._family = family
        sock = socket.socket(self._family, socket.SOCK_DGRAM)
        try:
            sock.setblocking(False)
        except OSError:
            sock.close()
            raise
        self._sock: socket.socket | None = sock

    def send_frame(self, frame: TelemetryFrame) -> int:
        """Validate signature and transmit canonical signed TelemetryFrame JSON over UDP."""
        if self._sock is None:
            raise RuntimeError("TelemetryUdpSender socket is closed")
        payload, norm = _canonical_dict_and_frame(frame)
        payload["signature"] = _validate_signature_hex(norm.signature)

        raw = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        if len(raw) > _MAX_UDP_PAYLOAD_BYTES:
            raise ValueError("Serialized telemetry frame exceeds max UDP datagram size")
        return self._sock.sendto(raw, (self.target_ip, self.port))

    def close(self) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()


@dataclass(frozen=True, slots=True)
class WaypointLeg:
    """One straight flight segment between two 3D coordinates over a fixed duration."""

    start: Coordinates
    end: Coordinates
    duration_sec: float

    def __post_init__(self) -> None:
        clean_start = _validate_coordinates("start", self.start)
        clean_end = _validate_coordinates("end", self.end)
        clean_dur = _require_positive_finite("duration_sec", self.duration_sec)
        object.__setattr__(self, "start", clean_start)
        object.__setattr__(self, "end", clean_end)
        object.__setattr__(self, "duration_sec", clean_dur)


def interpolate_coordinates(
    start: Coordinates,
    end: Coordinates,
    fraction: float,
) -> Coordinates:
    """Return a smooth intermediate point between start and end (fraction in [0.0, 1.0])."""
    clean_start = _validate_coordinates("start", start)
    clean_end = _validate_coordinates("end", end)
    frac = _require_finite_real("fraction", fraction)
    clamped = max(0.0, min(1.0, frac))

    if clamped == 0.0:
        return clean_start.model_copy()
    if clamped == 1.0:
        return clean_end.model_copy()

    raw_lat = clean_start.latitude + clamped * (clean_end.latitude - clean_start.latitude)
    lat = max(-90.0, min(90.0, 0.0 if raw_lat == 0.0 else raw_lat))
    dlon = ((clean_end.longitude - clean_start.longitude + 180.0) % 360.0) - 180.0
    raw_lon = clean_start.longitude + clamped * dlon
    lon_wrapped = ((raw_lon + 180.0) % 360.0) - 180.0
    lon = 0.0 if lon_wrapped == 0.0 else lon_wrapped
    raw_alt = ((1.0 - clamped) * clean_start.altitude_msl) + (clamped * clean_end.altitude_msl)
    alt = 0.0 if raw_alt == 0.0 else raw_alt
    return Coordinates(latitude=lat, longitude=lon, altitude_msl=alt)


def compute_velocity_vector(
    prev: Coordinates,
    curr: Coordinates,
    dt_sec: float,
) -> Vector3D:
    """Calculate local East-North-Up velocity (m/s) between two coordinates over dt_sec."""
    clean_prev = _validate_coordinates("prev", prev)
    clean_curr = _validate_coordinates("curr", curr)
    dt = _require_positive_finite("dt_sec", dt_sec)

    north_m = (clean_curr.latitude - clean_prev.latitude) * _METERS_PER_DEGREE_LAT
    dlon_deg = ((clean_curr.longitude - clean_prev.longitude + 180.0) % 360.0) - 180.0
    mid_lat_rad = math.radians((clean_prev.latitude + clean_curr.latitude) * 0.5)
    east_m = dlon_deg * _METERS_PER_DEGREE_LAT * math.cos(mid_lat_rad)
    alt_diff_m = clean_curr.altitude_msl - clean_prev.altitude_msl

    vx = east_m / dt
    vy = north_m / dt
    vz = alt_diff_m / dt
    if not (math.isfinite(vx) and math.isfinite(vy) and math.isfinite(vz)):
        raise ValueError("Computed velocity vector overflowed finite bounds")
    return Vector3D(
        x=0.0 if vx == 0.0 else vx,
        y=0.0 if vy == 0.0 else vy,
        z=0.0 if vz == 0.0 else vz,
    )


class FlightTrajectoryEmitter:
    """Stateful Ed25519-signed 3D UAV flight emitter advancing across ordered waypoints."""

    def __init__(
        self,
        drone_id: str,
        waypoints: list[Coordinates],
        leg_duration_sec: float = 10.0,
        step_sec: float = 1.0,
        start_timestamp_ns: int | None = None,
        max_velocity_mps: float | None = 35.0,
        max_descent_mps: float | None = 8.0,
        signing_key: SigningKey | bytes | str | None = None,
    ) -> None:
        if not isinstance(drone_id, str):
            raise TypeError("drone_id must be a string")
        if len(drone_id) > _MAX_DRONE_ID_LEN * 4:
            raise ValueError("drone_id exceeds maximum length")
        clean_id = drone_id.strip()
        if not clean_id or len(clean_id) > _MAX_DRONE_ID_LEN:
            raise ValueError("drone_id must be between 1 and 64 characters")

        if not isinstance(waypoints, (list, tuple)) or len(waypoints) < 2:
            raise ValueError("At least 2 waypoints are required to simulate flight movement")
        if len(waypoints) > _MAX_WAYPOINTS:
            raise ValueError(f"waypoints length cannot exceed {_MAX_WAYPOINTS}")

        clean_waypoints = [
            _validate_coordinates(f"waypoints[{i}]", wp) for i, wp in enumerate(waypoints)
        ]
        leg_dur = _require_positive_finite("leg_duration_sec", leg_duration_sec)
        step = _require_positive_finite("step_sec", step_sec)

        try:
            step_ns_val = round(step * _NANOSECONDS_PER_SECOND)
        except OverflowError as exc:
            raise ValueError("step_sec overflowed nanosecond range") from exc
        if step_ns_val < 1:
            raise ValueError("step_sec must resolve to at least 1 nanosecond")

        actual_step_sec = step_ns_val / float(_NANOSECONDS_PER_SECOND)
        try:
            ratio = leg_dur / actual_step_sec
            if not math.isfinite(ratio) or ratio > 1_000_000:
                raise ValueError("leg_duration_sec / step_sec exceeds safe bound")
            steps_per_leg = max(1, math.ceil(ratio))
        except OverflowError as exc:
            raise ValueError("leg_duration_sec / step_sec overflowed") from exc

        max_vel = (
            _require_positive_finite("max_velocity_mps", max_velocity_mps)
            if max_velocity_mps is not None
            else None
        )
        max_desc = (
            _require_positive_finite("max_descent_mps", max_descent_mps)
            if max_descent_mps is not None
            else None
        )

        if start_timestamp_ns is None:
            init_ts = time.time_ns()
        else:
            if (
                isinstance(start_timestamp_ns, bool)
                or not isinstance(start_timestamp_ns, int)
                or start_timestamp_ns <= 0
                or start_timestamp_ns > _MAX_TIMESTAMP_NS
            ):
                raise ValueError("start_timestamp_ns must be a valid positive nanosecond int")
            init_ts = start_timestamp_ns

        self._signing_key = _coerce_signing_key(signing_key)

        route_points = list(clean_waypoints)
        if route_points[-1] != route_points[0]:
            route_points.append(route_points[0].model_copy())

        actual_leg_dur = steps_per_leg * actual_step_sec

        self.legs: list[WaypointLeg] = [
            WaypointLeg(
                start=route_points[i],
                end=route_points[i + 1],
                duration_sec=actual_leg_dur,
            )
            for i in range(len(route_points) - 1)
        ]

        for idx, leg in enumerate(self.legs):
            dist_3d, drop_m = _displacement_3d_and_drop(leg.start, leg.end)
            if not (math.isfinite(dist_3d) and math.isfinite(drop_m)):
                raise ValueError(f"Leg {idx} displacement overflowed finite bounds")
            leg_speed = dist_3d / actual_leg_dur
            leg_drop_rate = drop_m / actual_leg_dur
            if max_vel is not None and leg_speed > max_vel:
                raise ValueError(
                    f"Leg {idx} speed {leg_speed:.2f} m/s exceeds max_velocity_mps={max_vel}"
                )
            if max_desc is not None and leg_drop_rate > max_desc:
                raise ValueError(
                    f"Leg {idx} descent {leg_drop_rate:.2f} m/s exceeds max_descent_mps={max_desc}"
                )

        self.drone_id = clean_id
        self.step_sec = actual_step_sec
        self.step_ns = step_ns_val
        self.steps_per_leg = steps_per_leg
        self.sequence_id = 0
        self._base_timestamp_utc_ns = init_ts
        self.timestamp_utc_ns = init_ts
        self._leg_index = 0
        self._step_in_leg = 0
        self._prev_position = self.legs[0].start

    @property
    def public_key_hex(self) -> str:
        """Return the hex-encoded Ed25519 VerifyKey paired with this emitter."""
        return self._signing_key.verify_key.encode().hex()

    def __repr__(self) -> str:
        return (
            f"<FlightTrajectoryEmitter drone_id={self.drone_id!r} "
            f"public_key_hex={self.public_key_hex[:16]}...>"
        )

    def _position_at_tick(self, seq_id: int) -> Coordinates:
        """Compute exact O(1) position along closed waypoint cycle for any seq_id >= 0."""
        if seq_id == 0:
            return self.legs[0].start.model_copy()
        total_cycle_steps = len(self.legs) * self.steps_per_leg
        cycle_idx = (seq_id - 1) % total_cycle_steps
        leg_idx = cycle_idx // self.steps_per_leg
        step_in_leg = (cycle_idx % self.steps_per_leg) + 1
        leg = self.legs[leg_idx]
        return interpolate_coordinates(leg.start, leg.end, step_in_leg / self.steps_per_leg)

    def frame_at(self, seq_id: int) -> TelemetryFrame:
        """Return a signed deterministic TelemetryFrame for seq_id in O(1) without mutation."""
        if isinstance(seq_id, bool) or not isinstance(seq_id, int) or seq_id < 0:
            raise ValueError("seq_id must be a non-negative integer")
        curr_pos = self._position_at_tick(seq_id)
        if seq_id == 0:
            velocity = Vector3D(x=0.0, y=0.0, z=0.0)
        else:
            prev_pos = self._position_at_tick(seq_id - 1)
            velocity = compute_velocity_vector(prev_pos, curr_pos, self.step_sec)

        unsigned = TelemetryFrame(
            drone_id=self.drone_id,
            sequence_id=seq_id,
            timestamp_utc_ns=self._base_timestamp_utc_ns + (seq_id * self.step_ns),
            position=curr_pos,
            velocity=velocity,
            signature="",
        )
        return sign_telemetry_frame(unsigned, self._signing_key)

    def next_frame(self) -> TelemetryFrame:
        """Advance one simulation tick and return the next signed TelemetryFrame."""
        leg = self.legs[self._leg_index]
        fraction = self._step_in_leg / self.steps_per_leg
        curr_pos = interpolate_coordinates(leg.start, leg.end, fraction)

        if self.sequence_id == 0:
            velocity = Vector3D(x=0.0, y=0.0, z=0.0)
        else:
            velocity = compute_velocity_vector(self._prev_position, curr_pos, self.step_sec)

        ts_now = self._base_timestamp_utc_ns + (self.sequence_id * self.step_ns)
        unsigned = TelemetryFrame(
            drone_id=self.drone_id,
            sequence_id=self.sequence_id,
            timestamp_utc_ns=ts_now,
            position=curr_pos,
            velocity=velocity,
            signature="",
        )
        frame = sign_telemetry_frame(unsigned, self._signing_key)

        self._prev_position = curr_pos
        self.sequence_id += 1
        self.timestamp_utc_ns = self._base_timestamp_utc_ns + (self.sequence_id * self.step_ns)
        self._step_in_leg += 1

        if self._step_in_leg > self.steps_per_leg:
            self._leg_index = (self._leg_index + 1) % len(self.legs)
            self._step_in_leg = 1

        return frame


def default_pune_patrol_waypoints() -> list[Coordinates]:
    """Sample patrol circuit near Pune (~110m-140m altitude, ~11 m/s smooth leg speed)."""
    return [
        Coordinates(latitude=18.5204, longitude=73.8567, altitude_msl=120.0),
        Coordinates(latitude=18.5214, longitude=73.8567, altitude_msl=130.0),
        Coordinates(latitude=18.5214, longitude=73.8577, altitude_msl=135.0),
        Coordinates(latitude=18.5204, longitude=73.8577, altitude_msl=125.0),
        Coordinates(latitude=18.5204, longitude=73.8567, altitude_msl=120.0),
    ]


def generate_mock_telemetry(
    drone_id: str,
    seq_id: int,
    start_timestamp_ns: int | None = None,
    signing_key: SigningKey | bytes | str | None = None,
) -> TelemetryFrame:
    """Produce one deterministic Ed25519-signed waypoint frame for seq_id in O(1) time."""
    if isinstance(seq_id, bool) or not isinstance(seq_id, int) or seq_id < 0:
        raise ValueError("seq_id must be a non-negative integer")
    base_ns = _DEFAULT_MOCK_START_NS if start_timestamp_ns is None else start_timestamp_ns
    emitter = FlightTrajectoryEmitter(
        drone_id=drone_id,
        waypoints=default_pune_patrol_waypoints(),
        leg_duration_sec=10.0,
        step_sec=1.0,
        start_timestamp_ns=base_ns,
        signing_key=signing_key,
    )
    return emitter.frame_at(seq_id)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    print("TOMOS Swarm-Sec Telemetry Emitter (Ed25519 Signed Waypoint Stream) initializing...")
    test_drone = f"UAV-{str(uuid.uuid4())[:8]}"
    waypoints = default_pune_patrol_waypoints()
    emitter = FlightTrajectoryEmitter(drone_id=test_drone, waypoints=waypoints)
    logger.info("Emitter verify key (hex): %s", emitter.public_key_hex)

    for _ in range(6):
        frame = emitter.next_frame()
        speed = math.hypot(frame.velocity.x, frame.velocity.y, frame.velocity.z)
        logger.info(
            "Emitting %s | seq=%d | lat=%.6f lon=%.6f alt=%.1fm | speed=%.2f m/s | sig=%s...",
            frame.drone_id,
            frame.sequence_id,
            frame.position.latitude,
            frame.position.longitude,
            frame.position.altitude_msl,
            speed,
            frame.signature[:16],
        )
        time.sleep(0.25)
