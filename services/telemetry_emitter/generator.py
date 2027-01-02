"""
Project Swarm-Sec — Telemetry Emitter (Task 1: Smooth 3D Waypoint Flight Simulator).

Generates realistic, physically valid TelemetryFrame sequences along 3D GPS waypoints
so downstream ingress filters (ReplayGuard & KinematicFilter) receive valid paths.
"""

from __future__ import annotations

import logging
import math
import time
import uuid
from dataclasses import dataclass

from contracts.telemetry_frame import Coordinates, TelemetryFrame, Vector3D

logger = logging.getLogger(__name__)

_METERS_PER_DEGREE_LAT = 111_320.0
_NANOSECONDS_PER_SECOND = 1_000_000_000
_MAX_DRONE_ID_LEN = 64
_MAX_TIMESTAMP_NS = 4_102_444_800_000_000_000  # 2100-01-01T00:00:00Z
_DEFAULT_MOCK_START_NS = 1_700_000_000_000_000_000


def _require_finite_real(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a finite number")
    try:
        val = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} overflowed float bounds") from exc
    if not math.isfinite(val):
        raise ValueError(f"{name} must be finite")
    return val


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


def _displacement_3d_and_drop(prev: Coordinates, curr: Coordinates) -> tuple[float, float]:
    north_m = (curr.latitude - prev.latitude) * _METERS_PER_DEGREE_LAT
    dlon_deg = ((curr.longitude - prev.longitude + 180.0) % 360.0) - 180.0
    mid_lat_rad = math.radians((prev.latitude + curr.latitude) * 0.5)
    east_m = dlon_deg * _METERS_PER_DEGREE_LAT * math.cos(mid_lat_rad)
    alt_diff_m = curr.altitude_msl - prev.altitude_msl
    return math.hypot(north_m, east_m, alt_diff_m), prev.altitude_msl - curr.altitude_msl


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

    lat = clean_start.latitude + clamped * (clean_end.latitude - clean_start.latitude)
    dlon = ((clean_end.longitude - clean_start.longitude + 180.0) % 360.0) - 180.0
    raw_lon = clean_start.longitude + clamped * dlon
    lon = ((raw_lon + 180.0) % 360.0) - 180.0
    alt = ((1.0 - clamped) * clean_start.altitude_msl) + (clamped * clean_end.altitude_msl)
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
    return Vector3D(x=vx, y=vy, z=vz)


class FlightTrajectoryEmitter:
    """Stateful 3D UAV flight emitter advancing smoothly across ordered waypoints."""

    def __init__(
        self,
        drone_id: str,
        waypoints: list[Coordinates],
        leg_duration_sec: float = 10.0,
        step_sec: float = 1.0,
        start_timestamp_ns: int | None = None,
        max_velocity_mps: float | None = 35.0,
        max_descent_mps: float | None = 8.0,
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

        clean_waypoints = [_validate_coordinates(f"waypoints[{i}]", wp) for i, wp in enumerate(waypoints)]
        leg_dur = _require_positive_finite("leg_duration_sec", leg_duration_sec)
        step = _require_positive_finite("step_sec", step_sec)

        try:
            step_ns_val = round(step * _NANOSECONDS_PER_SECOND)
        except OverflowError as exc:
            raise ValueError("step_sec overflowed nanosecond range") from exc
        if step_ns_val < 1:
            raise ValueError("step_sec must resolve to at least 1 nanosecond")

        try:
            ratio = leg_dur / step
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

        # Automatically close open patrol routes so wrapping back never teleports
        route_points = list(clean_waypoints)
        if route_points[-1] != route_points[0]:
            route_points.append(route_points[0].model_copy())

        actual_step_sec = step_ns_val / float(_NANOSECONDS_PER_SECOND)
        actual_leg_dur = steps_per_leg * actual_step_sec

        self.legs: list[WaypointLeg] = [
            WaypointLeg(start=route_points[i], end=route_points[i + 1], duration_sec=actual_leg_dur)
            for i in range(len(route_points) - 1)
        ]

        for idx, leg in enumerate(self.legs):
            dist_3d, drop_m = _displacement_3d_and_drop(leg.start, leg.end)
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
        """Return deterministic TelemetryFrame for seq_id in O(1) time without state mutation."""
        if isinstance(seq_id, bool) or not isinstance(seq_id, int) or seq_id < 0:
            raise ValueError("seq_id must be a non-negative integer")
        curr_pos = self._position_at_tick(seq_id)
        if seq_id == 0:
            velocity = Vector3D(x=0.0, y=0.0, z=0.0)
        else:
            prev_pos = self._position_at_tick(seq_id - 1)
            velocity = compute_velocity_vector(prev_pos, curr_pos, self.step_sec)

        return TelemetryFrame(
            drone_id=self.drone_id,
            sequence_id=seq_id,
            timestamp_utc_ns=self._base_timestamp_utc_ns + (seq_id * self.step_ns),
            position=curr_pos,
            velocity=velocity,
            signature="UNINITIALIZED_TEST_SIGNATURE",
        )

    def next_frame(self) -> TelemetryFrame:
        """Advance one simulation tick and return the next TelemetryFrame."""
        leg = self.legs[self._leg_index]
        fraction = self._step_in_leg / self.steps_per_leg
        curr_pos = interpolate_coordinates(leg.start, leg.end, fraction)

        if self.sequence_id == 0:
            velocity = Vector3D(x=0.0, y=0.0, z=0.0)
        else:
            velocity = compute_velocity_vector(self._prev_position, curr_pos, self.step_sec)

        ts_now = self._base_timestamp_utc_ns + (self.sequence_id * self.step_ns)
        frame = TelemetryFrame(
            drone_id=self.drone_id,
            sequence_id=self.sequence_id,
            timestamp_utc_ns=ts_now,
            position=curr_pos,
            velocity=velocity,
            signature="UNINITIALIZED_TEST_SIGNATURE",
        )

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
) -> TelemetryFrame:
    """Produce one deterministic waypoint frame for seq_id in O(1) time."""
    if isinstance(seq_id, bool) or not isinstance(seq_id, int) or seq_id < 0:
        raise ValueError("seq_id must be a non-negative integer")
    base_ns = _DEFAULT_MOCK_START_NS if start_timestamp_ns is None else start_timestamp_ns
    emitter = FlightTrajectoryEmitter(
        drone_id=drone_id,
        waypoints=default_pune_patrol_waypoints(),
        leg_duration_sec=10.0,
        step_sec=1.0,
        start_timestamp_ns=base_ns,
    )
    return emitter.frame_at(seq_id)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    print("TOMOS Swarm-Sec Telemetry Emitter (Task 1: Waypoint Simulation) initializing...")
    test_drone = f"UAV-{str(uuid.uuid4())[:8]}"
    waypoints = default_pune_patrol_waypoints()
    emitter = FlightTrajectoryEmitter(drone_id=test_drone, waypoints=waypoints)

    for _ in range(6):
        frame = emitter.next_frame()
        speed = math.hypot(frame.velocity.x, frame.velocity.y, frame.velocity.z)
        logger.info(
            "Emitting %s | seq=%d | lat=%.6f lon=%.6f alt=%.1fm | speed=%.2f m/s",
            frame.drone_id,
            frame.sequence_id,
            frame.position.latitude,
            frame.position.longitude,
            frame.position.altitude_msl,
            speed,
        )
        time.sleep(0.25)
