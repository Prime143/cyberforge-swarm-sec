import logging
import math
from collections import OrderedDict
from dataclasses import dataclass

from contracts.telemetry_frame import TelemetryFrame

logger = logging.getLogger(__name__)

_METERS_PER_DEGREE_LAT = 111_320.0
_NANOSECONDS_PER_SECOND = 1_000_000_000.0


@dataclass(slots=True)
class _KinematicState:
    """Last verified 3D position and UTC timestamp for one drone."""

    timestamp_utc_ns: int
    latitude: float
    longitude: float
    altitude_msl: float


class KinematicFilter:
    """Fail-closed 3D flight-physics and GPS-spoofing filter per drone_id."""

    def __init__(
        self,
        max_velocity_mps: float = 35.0,
        max_descent_mps: float = 8.0,
        gps_noise_margin_m: float = 2.0,
        max_tracked_drones: int = 10_000,
    ) -> None:
        if not math.isfinite(max_velocity_mps) or max_velocity_mps <= 0.0:
            raise ValueError("max_velocity_mps must be a positive finite number")
        if not math.isfinite(max_descent_mps) or max_descent_mps <= 0.0:
            raise ValueError("max_descent_mps must be a positive finite number")
        if not math.isfinite(gps_noise_margin_m) or gps_noise_margin_m < 0.0:
            raise ValueError("gps_noise_margin_m must be a non-negative finite number")
        if max_tracked_drones < 1:
            raise ValueError("max_tracked_drones must be at least 1")

        self.max_velocity = max_velocity_mps
        self.max_descent = max_descent_mps
        self.gps_noise_margin_m = gps_noise_margin_m
        self.max_tracked_drones = max_tracked_drones
        self._drones: OrderedDict[str, _KinematicState] = OrderedDict()

    def evaluate_kinematics(self, frame: TelemetryFrame) -> bool:
        """
        Validate telemetry against physical speed, descent, clock, and GPS-jump bounds.

        Rejected frames NEVER overwrite cached valid drone state so attackers cannot
        poison memory to lock out subsequent legitimate packets.
        """
        if not isinstance(frame, TelemetryFrame):
            logger.warning("KinematicFilter rejected invalid frame object")
            return False

        drone_id = frame.drone_id.strip()
        if not drone_id:
            logger.warning("KinematicFilter rejected frame with empty drone_id")
            return False

        ts_ns = frame.timestamp_utc_ns
        if isinstance(ts_ns, bool) or not isinstance(ts_ns, int) or ts_ns <= 0:
            logger.warning("KinematicFilter rejected invalid timestamp=%r for %s", ts_ns, drone_id)
            return False

        lat = frame.position.latitude
        lon = frame.position.longitude
        alt = frame.position.altitude_msl
        vx = frame.velocity.x
        vy = frame.velocity.y
        vz = frame.velocity.z

        if not (
            math.isfinite(lat)
            and math.isfinite(lon)
            and math.isfinite(alt)
            and math.isfinite(vx)
            and math.isfinite(vy)
            and math.isfinite(vz)
        ):
            logger.warning("KinematicFilter rejected non-finite float for %s", drone_id)
            return False

        if lat < -90.0 or lat > 90.0 or lon < -180.0 or lon > 180.0:
            logger.warning("KinematicFilter rejected out-of-range coordinates for %s", drone_id)
            return False

        # Reported speedometer & vertical descent sanity check (applies even on packet #1)
        reported_speed_mps = math.hypot(vx, vy, vz)
        if reported_speed_mps > self.max_velocity:
            logger.warning(
                "KinematicFilter dropped overspeed velocity: drone=%s speed=%.2f m/s limit=%.2f",
                drone_id,
                reported_speed_mps,
                self.max_velocity,
            )
            return False

        if -vz > self.max_descent:
            logger.warning(
                "KinematicFilter dropped rapid descent velocity: drone=%s vz=%.2f m/s limit=-%.2f",
                drone_id,
                vz,
                self.max_descent,
            )
            return False

        prev = self._drones.get(drone_id)
        if prev is None:
            if len(self._drones) >= self.max_tracked_drones:
                self._drones.popitem(last=False)
            self._drones[drone_id] = _KinematicState(
                timestamp_utc_ns=ts_ns,
                latitude=lat,
                longitude=lon,
                altitude_msl=alt,
            )
            return True

        dt_ns = ts_ns - prev.timestamp_utc_ns
        if dt_ns <= 0:
            logger.warning(
                "KinematicFilter dropped non-increasing timestamp: drone=%s dt_ns=%d",
                drone_id,
                dt_ns,
            )
            return False

        dt_sec = dt_ns / _NANOSECONDS_PER_SECOND
        north_m = (lat - prev.latitude) * _METERS_PER_DEGREE_LAT
        dlon_deg = ((lon - prev.longitude + 180.0) % 360.0) - 180.0
        mid_lat_rad = math.radians((prev.latitude + lat) * 0.5)
        east_m = dlon_deg * _METERS_PER_DEGREE_LAT * math.cos(mid_lat_rad)
        alt_diff_m = alt - prev.altitude_msl

        distance_3d_m = math.hypot(north_m, east_m, alt_diff_m)
        max_allowed_distance_m = (self.max_velocity * dt_sec) + self.gps_noise_margin_m
        if distance_3d_m > max_allowed_distance_m:
            logger.warning(
                "KinematicFilter blocked GPS spoof/teleport: drone=%s dist=%.2fm allowed=%.2fm dt=%.3fs",
                drone_id,
                distance_3d_m,
                max_allowed_distance_m,
                dt_sec,
            )
            return False

        altitude_drop_m = prev.altitude_msl - alt
        max_allowed_drop_m = (self.max_descent * dt_sec) + self.gps_noise_margin_m
        if altitude_drop_m > max_allowed_drop_m:
            logger.warning(
                "KinematicFilter blocked altitude drop anomaly: drone=%s drop=%.2fm allowed=%.2fm",
                drone_id,
                altitude_drop_m,
                max_allowed_drop_m,
            )
            return False

        self._drones.move_to_end(drone_id)
        prev.timestamp_utc_ns = ts_ns
        prev.latitude = lat
        prev.longitude = lon
        prev.altitude_msl = alt
        return True
