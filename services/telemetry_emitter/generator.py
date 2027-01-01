"""
Project Swarm-Sec — Telemetry Emitter (Task 1: Smooth 3D Waypoint Flight Simulator).

Generates realistic, physically valid TelemetryFrame sequences along 3D GPS waypoints
so downstream ingress filters (ReplayGuard & KinematicFilter) receive realistic flight paths.
"""

from __future__ import annotations

import logging
import math
import time
import uuid
from dataclasses import dataclass

from contracts.telemetry_frame import Coordinates, TelemetryFrame, Vector3D

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

_METERS_PER_DEGREE_LAT = 111_320.0
_NANOSECONDS_PER_SECOND = 1_000_000_000


@dataclass(frozen=True, slots=True)
class WaypointLeg:
    """One straight flight segment between two 3D coordinates over a fixed duration."""

    start: Coordinates
    end: Coordinates
    duration_sec: float

    def __post_init__(self) -> None:
        if not math.isfinite(self.duration_sec) or self.duration_sec <= 0.0:
            raise ValueError("duration_sec must be a positive finite number")


def interpolate_coordinates(start: Coordinates, end: Coordinates, fraction: float) -> Coordinates:
    """Return a smooth intermediate point between start and end (fraction in [0.0, 1.0])."""
    clamped = max(0.0, min(1.0, fraction))
    lat = start.latitude + clamped * (end.latitude - start.latitude)
    dlon = ((end.longitude - start.longitude + 180.0) % 360.0) - 180.0
    raw_lon = start.longitude + clamped * dlon
    # Wrap back into standard WGS-84 range [-180.0, 180.0]
    lon = ((raw_lon + 180.0) % 360.0) - 180.0
    alt = start.altitude_msl + clamped * (end.altitude_msl - start.altitude_msl)
    return Coordinates(latitude=lat, longitude=lon, altitude_msl=alt)


def compute_velocity_vector(prev: Coordinates, curr: Coordinates, dt_sec: float) -> Vector3D:
    """Calculate local East-North-Up velocity (m/s) between two coordinates over dt_sec."""
    if dt_sec <= 0.0:
        raise ValueError("dt_sec must be positive")
    north_m = (curr.latitude - prev.latitude) * _METERS_PER_DEGREE_LAT
    dlon_deg = ((curr.longitude - prev.longitude + 180.0) % 360.0) - 180.0
    mid_lat_rad = math.radians((prev.latitude + curr.latitude) * 0.5)
    east_m = dlon_deg * _METERS_PER_DEGREE_LAT * math.cos(mid_lat_rad)
    alt_diff_m = curr.altitude_msl - prev.altitude_msl
    return Vector3D(x=east_m / dt_sec, y=north_m / dt_sec, z=alt_diff_m / dt_sec)


class FlightTrajectoryEmitter:
    """Stateful 3D UAV flight emitter advancing smoothly across ordered waypoints."""

    def __init__(
        self,
        drone_id: str,
        waypoints: list[Coordinates],
        leg_duration_sec: float = 10.0,
        step_sec: float = 1.0,
        start_timestamp_ns: int | None = None,
    ) -> None:
        if not drone_id.strip():
            raise ValueError("drone_id cannot be empty")
        if len(waypoints) < 2:
            raise ValueError("At least 2 waypoints are required to simulate flight movement")
        if not math.isfinite(leg_duration_sec) or leg_duration_sec <= 0.0:
            raise ValueError("leg_duration_sec must be a positive finite number")
        if not math.isfinite(step_sec) or step_sec <= 0.0:
            raise ValueError("step_sec must be a positive finite number")

        self.drone_id = drone_id.strip()
        self.step_sec = step_sec
        self.step_ns = round(step_sec * _NANOSECONDS_PER_SECOND)
        self.steps_per_leg = max(1, round(leg_duration_sec / step_sec))

        self.legs: list[WaypointLeg] = [
            WaypointLeg(start=waypoints[i], end=waypoints[i + 1], duration_sec=leg_duration_sec)
            for i in range(len(waypoints) - 1)
        ]

        self.sequence_id = 0
        self.timestamp_utc_ns = start_timestamp_ns if start_timestamp_ns is not None else time.time_ns()
        self._leg_index = 0
        self._step_in_leg = 0
        self._prev_position = self.legs[0].start

    def next_frame(self) -> TelemetryFrame:
        """Advance one simulation tick and return the next TelemetryFrame."""
        leg = self.legs[self._leg_index]
        fraction = self._step_in_leg / self.steps_per_leg
        curr_pos = interpolate_coordinates(leg.start, leg.end, fraction)

        if self.sequence_id == 0:
            velocity = Vector3D(x=0.0, y=0.0, z=0.0)
        else:
            velocity = compute_velocity_vector(self._prev_position, curr_pos, self.step_sec)

        frame = TelemetryFrame(
            drone_id=self.drone_id,
            sequence_id=self.sequence_id,
            timestamp_utc_ns=self.timestamp_utc_ns,
            position=curr_pos,
            velocity=velocity,
            signature="UNINITIALIZED_TEST_SIGNATURE",  # Task 2 replaces this with Ed25519 signing
        )

        # Advance counters for the next tick
        self._prev_position = curr_pos
        self.sequence_id += 1
        self.timestamp_utc_ns += self.step_ns
        self._step_in_leg += 1

        if self._step_in_leg > self.steps_per_leg:
            if self._leg_index + 1 < len(self.legs):
                self._leg_index += 1
                self._step_in_leg = 1
            else:
                # Loop back cleanly to the first waypoint when route completes
                self._leg_index = 0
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


def generate_mock_telemetry(drone_id: str, seq_id: int) -> TelemetryFrame:
    """Compatibility helper producing one deterministic waypoint frame for seq_id."""
    emitter = FlightTrajectoryEmitter(
        drone_id=drone_id,
        waypoints=default_pune_patrol_waypoints(),
        leg_duration_sec=10.0,
        step_sec=1.0,
        start_timestamp_ns=time.time_ns() - (max(0, seq_id) * _NANOSECONDS_PER_SECOND),
    )
    frame = emitter.next_frame()
    for _ in range(seq_id):
        frame = emitter.next_frame()
    return frame


if __name__ == "__main__":
    print("TOMOS Swarm-Sec Telemetry Emitter (Task 1: Waypoint Simulation) initializing...")
    test_drone = f"UAV-{str(uuid.uuid4())[:8]}"
    emitter = FlightTrajectoryEmitter(drone_id=test_drone, waypoints=default_pune_patrol_waypoints())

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
