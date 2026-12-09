"""G3: sync frame caps (D1, O1).

Python counterpart of examples/skill/g3-frame.lang.
"""

from dataclasses import dataclass

NAT_TOP = 2**64 - 1
FRAME_HEAD_BYTES = 8
SNAP_INPUT_MAX = 2**32 - 1
MAX_SYNC_REQUEST_FRAME_SIZE = 4 * 1024 * 1024


def sat_add(a: int, b: int) -> int:
    return min(a + b, NAT_TOP)


@dataclass(frozen=True)
class FrameHead:
    raw: int
    body: int


def frame_body_sum(n: int) -> int:
    return sat_add(32, sat_add(n, n // 6))


def frame_body_cap(n: int) -> int:
    total = frame_body_sum(n)
    return total if total <= SNAP_INPUT_MAX else 0


def frame_wire_cap(limit: int) -> int:
    return sat_add(FRAME_HEAD_BYTES, frame_body_cap(limit))


def frame_raw_flag(limit: int, head: FrameHead) -> int:
    return int(head.raw <= limit)


@dataclass(frozen=True)
class Params:
    ticks_per_second: int
    ban_ticks: int
    reconnect_ticks: int
    committee_size: int
    fault_bound: int
    step_window: int
    banned_per_ip: int = 1
    peer_exchange: int = 128
    established: int = 128
    privileged_reserve: int = 50
    per_public_peer: int = 2
    permits_per_peer: int = 2
    epoch_streams: int = 5
    committee_streams: int = 1
    batch_digests: int = 500
    sync_frame: int = MAX_SYNC_REQUEST_FRAME_SIZE
    gossip_transmit: int = 24579
    kad_records: int = 1024
    future_skew_secs: int = 300


def params_at(rate: int, ban_secs: int, reconnect_secs: int, n: int, f: int, w: int) -> Params | None:
    """The record at a tick rate; None when a tick duration is past the Nat range."""
    ban_ticks = ban_secs * rate
    reconnect_ticks = reconnect_secs * rate
    if max(ban_ticks, reconnect_ticks) > NAT_TOP:
        return None
    return Params(rate, ban_ticks, reconnect_ticks, n, f, w)


def show_option(value: int | None) -> str:
    return "none" if value is None else str(value)


def main() -> None:
    wire_cap_60 = frame_wire_cap(60)
    oversized_allowed = frame_raw_flag(60, FrameHead(61, 0))
    params = params_at(1, 1800, 600, 4, 1, 1)
    sync_limit = None if params is None else params.sync_frame
    if wire_cap_60 != 110:
        raise SystemExit("g3: law d1WireCap60 failed")
    if oversized_allowed != 0:
        raise SystemExit("g3: law o1OversizedRejected failed")
    print(wire_cap_60)
    print(oversized_allowed)
    print(show_option(sync_limit))


if __name__ == "__main__":
    main()
