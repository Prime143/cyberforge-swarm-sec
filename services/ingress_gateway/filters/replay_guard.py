import logging
from collections import OrderedDict, deque
from dataclasses import dataclass, field

from contracts.telemetry_frame import TelemetryFrame

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class _DroneSequenceState:
    """Per-drone O(1) sliding-window anti-replay state."""

    highest_seq: int
    order: deque[int] = field(default_factory=deque)
    seen: set[int] = field(default_factory=set)


class ReplayGuard:
    """Fail-closed O(1) anti-replay engine scoped per drone_id."""

    def __init__(
        self,
        window_size: int = 100,
        max_tracked_drones: int = 10_000,
    ) -> None:
        if window_size < 1:
            raise ValueError("window_size must be at least 1")
        if max_tracked_drones < 1:
            raise ValueError("max_tracked_drones must be at least 1")

        self.window_size = window_size
        self.max_tracked_drones = max_tracked_drones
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

        drone_id = frame.drone_id.strip()
        if not drone_id:
            logger.warning("ReplayGuard rejected frame with empty drone_id")
            return False

        seq = frame.sequence_id
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            logger.warning("ReplayGuard rejected invalid sequence_id=%r for %s", seq, drone_id)
            return False

        state = self._drones.get(drone_id)
        if state is None:
            if len(self._drones) >= self.max_tracked_drones:
                self._drones.popitem(last=False)
            fresh_state = _DroneSequenceState(highest_seq=seq)
            fresh_state.order.append(seq)
            fresh_state.seen.add(seq)
            self._drones[drone_id] = fresh_state
            return True

        self._drones.move_to_end(drone_id)
        floor_seq = state.highest_seq - self.window_size
        if seq <= floor_seq:
            logger.warning(
                "ReplayGuard dropped stale packet: drone=%s seq=%d floor=%d",
                drone_id,
                seq,
                floor_seq,
            )
            return False

        if seq in state.seen:
            logger.warning(
                "ReplayGuard dropped duplicate replay: drone=%s seq=%d",
                drone_id,
                seq,
            )
            return False

        state.highest_seq = max(state.highest_seq, seq)

        if len(state.order) >= self.window_size:
            evicted = state.order.popleft()
            state.seen.discard(evicted)

        state.order.append(seq)
        state.seen.add(seq)
        return True
