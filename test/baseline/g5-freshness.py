"""G5: stale Kademlia record rejection without store mutation (E3, O1).

Python counterpart of examples/skill/g5-freshness.lang.
"""

from dataclasses import dataclass
from enum import Enum, auto

NAT_TOP = 2**64 - 1


def sat_add(a: int, b: int) -> int:
    return min(a + b, NAT_TOP)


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
    sync_frame: int = 4 * 1024 * 1024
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


@dataclass(frozen=True)
class RecordStamp:
    signed: int
    effective: int


def stamp_ceiling(params: Params, observed: int) -> int:
    return sat_add(observed, params.future_skew_secs)


def stamp_admit(params: Params, signed: int, observed: int) -> RecordStamp:
    return RecordStamp(signed, min(signed, stamp_ceiling(params, observed)))


def stamp_clamped(stamp: RecordStamp) -> bool:
    return stamp.signed > stamp.effective


def stamp_legacy(params: Params, signed: int, observed: int) -> RecordStamp:
    admitted = stamp_admit(params, signed, observed)
    return RecordStamp(signed, 0) if stamp_clamped(admitted) else admitted


def stamp_normalize(params: Params, observed: int, cached: RecordStamp) -> RecordStamp:
    ceiling = stamp_ceiling(params, observed)
    if cached.signed <= ceiling:
        return RecordStamp(cached.signed, cached.signed)
    if cached.effective <= ceiling:
        return cached
    return stamp_legacy(params, cached.signed, observed)


def stamp_supersedes_norm(params: Params, observed: int, candidate: int, cached: RecordStamp) -> bool:
    if not stamp_clamped(cached):
        return candidate > cached.signed
    return (
        candidate <= stamp_ceiling(params, observed)
        or candidate > cached.signed
        or cached.effective <= observed
    )


def stamp_supersedes(params: Params, observed: int, incoming: RecordStamp, cached: RecordStamp) -> bool:
    """An equal signed time never supersedes."""
    if incoming.signed == cached.signed:
        return False
    return stamp_supersedes_norm(params, observed, incoming.signed, stamp_normalize(params, observed, cached))


def record_observed(params: Params, tick: int) -> int:
    """The local clock in seconds at a tick; a rate of 0 gives 0."""
    return tick // params.ticks_per_second if params.ticks_per_second else 0


@dataclass(frozen=True)
class RecordKey:
    key: int


@dataclass(frozen=True)
class RecordLimits:
    value_bytes: int
    pending: int
    interval: int


@dataclass(frozen=True)
class RetainOwners:
    keys: frozenset[RecordKey]
    cap: int


RETAIN_ALL = None
RecordRetention = RetainOwners | None


def kad_retains(key: RecordKey, retention: RecordRetention) -> bool:
    return retention is None or key in retention.keys


def kad_put_cap(params: Params, retention: RecordRetention) -> int:
    return params.kad_records if retention is None else retention.cap


@dataclass(frozen=True)
class KadRecord:
    key: RecordKey
    value: int
    n_bytes: int


@dataclass(frozen=True)
class KadEntry:
    record: KadRecord
    stamp: RecordStamp


KadStore = tuple[KadEntry, ...]


def kad_get(key: RecordKey, store: KadStore) -> KadEntry | None:
    return next((entry for entry in store if entry.record.key == key), None)


def kad_has(key: RecordKey, store: KadStore) -> bool:
    return kad_get(key, store) is not None


def kad_len(store: KadStore) -> int:
    return len(store)


def kad_set(entry: KadEntry, store: KadStore) -> KadStore:
    """Replace the row of the key in place, or add the entry at the end."""
    if kad_has(entry.record.key, store):
        return tuple(entry if row.record.key == entry.record.key else row for row in store)
    return store + (entry,)


class KadVerdict(Enum):
    STORED = "kadStored"
    OLDER = "kadOlder"
    MAX_RECORDS = "kadMaxRecords"
    VALUE_TOO_LARGE = "kadValueTooLarge"


@dataclass(frozen=True)
class KadPut:
    store: KadStore
    verdict: KadVerdict


class RecordFreshness(Enum):
    NEWER = auto()
    IDENTICAL = auto()
    OLDER = auto()


def kad_full_flag(cap: int, own: RecordKey, record: KadRecord, store: KadStore) -> bool:
    """The cap refuses a new key that is not the own key when the count is at the cap."""
    return not kad_has(record.key, store) and record.key != own and cap <= kad_len(store)


def kad_keep_stamp(record: KadRecord, stamp: RecordStamp, store: KadStore) -> RecordStamp:
    """The stored stamp when the stored value is the same, else the stamp of the put."""
    entry = kad_get(record.key, store)
    if entry is not None and entry.record.value == record.value:
        return entry.stamp
    return stamp


def kad_put(
    params: Params,
    limits: RecordLimits,
    retention: RecordRetention,
    own: RecordKey,
    record: KadRecord,
    stamp: RecordStamp,
    store: KadStore,
) -> KadPut:
    """The store changes only with the verdict STORED."""
    if not kad_retains(record.key, retention):
        return KadPut(store, KadVerdict.MAX_RECORDS)
    if limits.value_bytes <= record.n_bytes:
        return KadPut(store, KadVerdict.VALUE_TOO_LARGE)
    if kad_full_flag(kad_put_cap(params, retention), own, record, store):
        return KadPut(store, KadVerdict.MAX_RECORDS)
    entry = KadEntry(record, kad_keep_stamp(record, stamp, store))
    return KadPut(kad_set(entry, store), KadVerdict.STORED)


def record_freshness(
    params: Params, observed: int, record: KadRecord, incoming: RecordStamp, store: KadStore
) -> RecordFreshness:
    entry = kad_get(record.key, store)
    if entry is None:
        return RecordFreshness.NEWER
    if entry.record.value == record.value:
        return RecordFreshness.IDENTICAL
    if stamp_supersedes(params, observed, incoming, entry.stamp):
        return RecordFreshness.NEWER
    return RecordFreshness.OLDER


def kad_accept(
    params: Params,
    limits: RecordLimits,
    retention: RecordRetention,
    own: RecordKey,
    tick: int,
    incoming: RecordStamp,
    record: KadRecord,
    store: KadStore,
) -> KadPut:
    """The freshness check in front of the put: an older record does not change the store."""
    freshness = record_freshness(params, record_observed(params, tick), record, incoming, store)
    if freshness is RecordFreshness.OLDER:
        return KadPut(store, KadVerdict.OLDER)
    return kad_put(params, limits, retention, own, record, incoming, store)


def stale_step() -> KadPut | None:
    params = params_at(1, 1800, 600, 4, 1, 1)
    if params is None:
        return None
    cached = KadEntry(KadRecord(RecordKey(2), 11, 64), stamp_admit(params, 900, 1000))
    return kad_accept(
        params,
        RecordLimits(65536, 39, 30),
        RETAIN_ALL,
        RecordKey(1),
        1000,
        stamp_admit(params, 800, 1000),
        KadRecord(RecordKey(2), 22, 64),
        (cached,),
    )


def main() -> None:
    step = stale_step()
    stale_verdict = None if step is None else step.verdict
    store_len_after_stale = None if step is None else kad_len(step.store)
    if stale_verdict is not KadVerdict.OLDER:
        raise SystemExit("g5: law e3StaleRejected failed")
    if store_len_after_stale != 1:
        raise SystemExit("g5: law o1StoreKept failed")
    print("none" if stale_verdict is None else f"some {stale_verdict.value}")
    print("none" if store_len_after_stale is None else store_len_after_stale)


if __name__ == "__main__":
    main()
