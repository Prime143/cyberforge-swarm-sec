import logging
from collections import OrderedDict
from dataclasses import dataclass

from contracts.telemetry_frame import TelemetryFrame

logger = logging.getLogger(__name__)

_MAX_DRONE_ID_LEN = 64
_MAX_WINDOW_SIZE = 100_000


@dataclass(slots=True)
class _DroneSequenceState:
    """Per-drone O(1) sequence-indexed sliding-window anti-replay state."""

    highest_seq: int
    window_mask: int = 1


class ReplayGuard:
    """Fail-closed O(1) anti-replay engine scoped per drone_id."""

    def __init__(
        self,
        window_size: int = 100,
        max_tracked_drones: int = 10_000,
    ) -> None:
        if (
            isinstance(window_size, bool)
            or not isinstance(window_size, int)
            or window_size < 1
            or window_size > _MAX_WINDOW_SIZE
        ):
            raise ValueError(f"window_size must be an integer in [1, {_MAX_WINDOW_SIZE}]")
        if (
            isinstance(max_tracked_drones, bool)
            or not isinstance(max_tracked_drones, int)
            or max_tracked_drones < 1
        ):
            raise ValueError("max_tracked_drones must be a positive integer")

        self.window_size = window_size
        self.max_tracked_drones = max_tracked_drones
        self._window_full_mask = (1 << window_size) - 1
        self._drones: OrderedDict[str, _DroneSequenceState] = OrderedDict()

    def check_replay(self, frame: TelemetryFrame) -> bool:
        """
        Validate packet freshness for a single drone.

        Returns True only when sequence_id is non-negative, strictly newer than
        the sliding window floor, and has never been accepted inside the window.
        """
        if not isinstance(frame, TelemetryFrame):
            logger.warning("ReplayGuard rejected invalid frame object")
            return False

        raw_id = frame.drone_id
        if not isinstance(raw_id, str) or len(raw_id) > _MAX_DRONE_ID_LEN * 4:
            logger.warning("ReplayGuard rejected invalid drone_id")
            return False

        drone_id = raw_id.strip()
        if not drone_id or len(drone_id) > _MAX_DRONE_ID_LEN:
            logger.warning("ReplayGuard rejected invalid drone_id length")
            return False

        seq = frame.sequence_id
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            logger.warning("ReplayGuard rejected invalid sequence_id=%r for %s", seq, drone_id)
            return False

        state = self._drones.get(drone_id)
        if state is None:
            if len(self._drones) >= self.max_tracked_drones:
                evicted_id, _ = self._drones.popitem(last=False)
                logger.warning(
                    "ReplayGuard evicted LRU drone=%s at capacity=%d",
                    evicted_id,
                    self.max_tracked_drones,
                )
            self._drones[drone_id] = _DroneSequenceState(highest_seq=seq, window_mask=1)
            return True

        floor_seq = state.highest_seq - self.window_size
        if seq <= floor_seq:
            logger.warning(
                "ReplayGuard dropped stale packet: drone=%s seq=%d floor=%d",
                drone_id,
                seq,
                floor_seq,
            )
            return False

        if seq <= state.highest_seq:
            offset = state.highest_seq - seq
            bit = 1 << offset
            if state.window_mask & bit:
                logger.warning(
                    "ReplayGuard dropped duplicate replay: drone=%s seq=%d",
                    drone_id,
                    seq,
                )
                return False
            state.window_mask |= bit
            self._drones.move_to_end(drone_id)
            return True

        delta = seq - state.highest_seq
        if delta >= self.window_size:
            state.window_mask = 1
        else:
            state.window_mask = ((state.window_mask << delta) | 1) & self._window_full_mask

        state.highest_seq = seq
        self._drones.move_to_end(drone_id)
        return True
