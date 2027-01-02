import logging
import math
from collections import OrderedDict
from dataclasses import dataclass

from contracts.telemetry_frame import Coordinates, TelemetryFrame, Vector3D

logger = logging.getLogger(__name__)

_METERS_PER_DEGREE_LAT = 111_320.0
_NANOSECONDS_PER_SECOND = 1_000_000_000
_MAX_DRONE_ID_LEN = 64
_MAX_TIMESTAMP_NS = 4_102_444_800_000_000_000  # 2100-01-01T00:00:00Z
_ANCHOR_WINDOW_NS = 1_000_000_000  # 1s displacement anchor defeats micro-tick creep


def _is_finite_real(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(float(value))
    except OverflowError:
        return False


@dataclass(slots=True)
class _KinematicState:
    """Last verified 3D position, UTC timestamp, and anchored noise window for one drone."""

    timestamp_utc_ns: int
    latitude: float
    longitude: float
    altitude_msl: float
    anchor_timestamp_utc_ns: int
    anchor_latitude: float
    anchor_longitude: float
    anchor_altitude_msl: float


class KinematicFilter:
    """Fail-closed 3D flight-physics and GPS-spoofing filter per drone_id."""

    def __init__(
        self,
        max_velocity_mps: float = 35.0,
        max_descent_mps: float = 8.0,
        gps_noise_margin_m: float = 2.0,
        max_tracked_drones: int = 10_000,
    ) -> None:
        if not _is_finite_real(max_velocity_mps) or float(max_velocity_mps) <= 0.0:
            raise ValueError("max_velocity_mps must be a positive finite number")
        if not _is_finite_real(max_descent_mps) or float(max_descent_mps) <= 0.0:
            raise ValueError("max_descent_mps must be a positive finite number")
        if not _is_finite_real(gps_noise_margin_m) or float(gps_noise_margin_m) < 0.0:
            raise ValueError("gps_noise_margin_m must be a non-negative finite number")
        if (
            isinstance(max_tracked_drones, bool)
            or not isinstance(max_tracked_drones, int)
            or max_tracked_drones < 1
        ):
            raise ValueError("max_tracked_drones must be a positive integer")

        self.max_velocity = float(max_velocity_mps)
        self.max_descent = float(max_descent_mps)
        self.gps_noise_margin_m = float(gps_noise_margin_m)
        self.max_tracked_drones = max_tracked_drones
        self._drones: OrderedDict[str, _KinematicState] = OrderedDict()

    @staticmethod
    def _compute_3d_deltas(
        lat1: float,
        lon1: float,
        alt1: float,
        lat2: float,
        lon2: float,
        alt2: float,
    ) -> tuple[float, float]:
        """Return (3d_distance_m, downward_drop_m) using shortest longitude arc."""
        north_m = (lat2 - lat1) * _METERS_PER_DEGREE_LAT
        dlon_deg = ((lon2 - lon1 + 180.0) % 360.0) - 180.0
        mid_lat_rad = math.radians((lat1 + lat2) * 0.5)
        east_m = dlon_deg * _METERS_PER_DEGREE_LAT * math.cos(mid_lat_rad)
        alt_diff_m = alt2 - alt1
        return math.hypot(north_m, east_m, alt_diff_m), alt1 - alt2

    def evaluate_kinematics(self, frame: TelemetryFrame) -> bool:
        """
        Validate telemetry against physical speed, descent, clock, and GPS-jump bounds.

        Rejected frames NEVER overwrite cached valid drone state so attackers cannot
        poison memory to lock out subsequent legitimate packets.
        """
        if not isinstance(frame, TelemetryFrame):
            logger.warning("KinematicFilter rejected invalid frame object")
            return False

        raw_id = frame.drone_id
        if not isinstance(raw_id, str) or len(raw_id) > _MAX_DRONE_ID_LEN * 4:
            logger.warning("KinematicFilter rejected invalid drone_id")
            return False

        drone_id = raw_id.strip()
        if not drone_id or len(drone_id) > _MAX_DRONE_ID_LEN:
            logger.warning("KinematicFilter rejected invalid drone_id length")
            return False

        ts_ns = frame.timestamp_utc_ns
        if (
            isinstance(ts_ns, bool)
            or not isinstance(ts_ns, int)
            or ts_ns <= 0
            or ts_ns > _MAX_TIMESTAMP_NS
        ):
            logger.warning("KinematicFilter rejected invalid timestamp=%r for %s", ts_ns, drone_id)
            return False

        if not isinstance(frame.position, Coordinates) or not isinstance(frame.velocity, Vector3D):
            logger.warning("KinematicFilter rejected malformed sub-models for %s", drone_id)
            return False

        lat = frame.position.latitude
        lon = frame.position.longitude
        alt = frame.position.altitude_msl
        vx = frame.velocity.x
        vy = frame.velocity.y
        vz = frame.velocity.z

        if not (
            _is_finite_real(lat)
            and _is_finite_real(lon)
            and _is_finite_real(alt)
            and _is_finite_real(vx)
            and _is_finite_real(vy)
            and _is_finite_real(vz)
        ):
            logger.warning("KinematicFilter rejected non-finite or bool numeric for %s", drone_id)
            return False

        lat_f = float(lat)
        lon_f = float(lon)
        alt_f = float(alt)
        vx_f = float(vx)
        vy_f = float(vy)
        vz_f = float(vz)

        if lat_f < -90.0 or lat_f > 90.0 or lon_f < -180.0 or lon_f > 180.0:
            logger.warning("KinematicFilter rejected out-of-range coordinates for %s", drone_id)
            return False

        reported_speed_mps = math.hypot(vx_f, vy_f, vz_f)
        if not math.isfinite(reported_speed_mps) or reported_speed_mps > self.max_velocity:
            logger.warning(
                "KinematicFilter dropped overspeed velocity: drone=%s speed=%.2f m/s limit=%.2f",
                drone_id,
                reported_speed_mps,
                self.max_velocity,
            )
            return False

        if -vz_f > self.max_descent:
            logger.warning(
                "KinematicFilter dropped rapid descent: drone=%s vz=%.2f m/s limit=-%.2f",
                drone_id,
                vz_f,
                self.max_descent,
            )
            return False

        prev = self._drones.get(drone_id)
        if prev is None:
            if len(self._drones) >= self.max_tracked_drones:
                evicted_id, _ = self._drones.popitem(last=False)
                logger.warning(
                    "KinematicFilter evicted LRU drone=%s at capacity=%d",
                    evicted_id,
                    self.max_tracked_drones,
                )
            self._drones[drone_id] = _KinematicState(
                timestamp_utc_ns=ts_ns,
                latitude=lat_f,
                longitude=lon_f,
                altitude_msl=alt_f,
                anchor_timestamp_utc_ns=ts_ns,
                anchor_latitude=lat_f,
                anchor_longitude=lon_f,
                anchor_altitude_msl=alt_f,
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

        try:
            dt_sec = dt_ns / float(_NANOSECONDS_PER_SECOND)
            anchor_dt_ns = ts_ns - prev.anchor_timestamp_utc_ns
            anchor_dt_sec = anchor_dt_ns / float(_NANOSECONDS_PER_SECOND)
        except OverflowError:
            logger.warning("KinematicFilter rejected timestamp delta overflow for %s", drone_id)
            return False

        if not (math.isfinite(dt_sec) and math.isfinite(anchor_dt_sec)):
            logger.warning("KinematicFilter rejected non-finite dt for %s", drone_id)
            return False

        distance_3d_m, altitude_drop_m = self._compute_3d_deltas(
            prev.latitude,
            prev.longitude,
            prev.altitude_msl,
            lat_f,
            lon_f,
            alt_f,
        )
        max_allowed_distance_m = (self.max_velocity * dt_sec) + self.gps_noise_margin_m
        if (
            not math.isfinite(distance_3d_m)
            or not math.isfinite(max_allowed_distance_m)
            or distance_3d_m > max_allowed_distance_m
        ):
            logger.warning(
                "KinematicFilter blocked GPS spoof: drone=%s dist=%.2fm max=%.2fm dt=%.3fs",
                drone_id,
                distance_3d_m,
                max_allowed_distance_m,
                dt_sec,
            )
            return False

        max_allowed_drop_m = (self.max_descent * dt_sec) + self.gps_noise_margin_m
        if (
            not math.isfinite(altitude_drop_m)
            or not math.isfinite(max_allowed_drop_m)
            or altitude_drop_m > max_allowed_drop_m
        ):
            logger.warning(
                "KinematicFilter blocked altitude drop: drone=%s drop=%.2fm allowed=%.2fm",
                drone_id,
                altitude_drop_m,
                max_allowed_drop_m,
            )
            return False

        # Anchor-window check stops micro-tick bursts from accumulating free noise margin
        anchor_dist_m, anchor_drop_m = self._compute_3d_deltas(
            prev.anchor_latitude,
            prev.anchor_longitude,
            prev.anchor_altitude_msl,
            lat_f,
            lon_f,
            alt_f,
        )
        max_anchor_dist_m = (self.max_velocity * anchor_dt_sec) + self.gps_noise_margin_m
        max_anchor_drop_m = (self.max_descent * anchor_dt_sec) + self.gps_noise_margin_m
        if (
            not math.isfinite(anchor_dist_m)
            or not math.isfinite(max_anchor_dist_m)
            or not math.isfinite(anchor_drop_m)
            or not math.isfinite(max_anchor_drop_m)
            or anchor_dist_m > max_anchor_dist_m
            or anchor_drop_m > max_anchor_drop_m
        ):
            logger.warning(
                "KinematicFilter blocked cumulative drift creep: drone=%s dist=%.2fm max=%.2fm",
                drone_id,
                anchor_dist_m,
                max_anchor_dist_m,
            )
            return False

        self._drones.move_to_end(drone_id)
        prev.timestamp_utc_ns = ts_ns
        prev.latitude = lat_f
        prev.longitude = lon_f
        prev.altitude_msl = alt_f
        if anchor_dt_ns >= _ANCHOR_WINDOW_NS:
            prev.anchor_timestamp_utc_ns = ts_ns
            prev.anchor_latitude = lat_f
            prev.anchor_longitude = lon_f
            prev.anchor_altitude_msl = alt_f
        return True
