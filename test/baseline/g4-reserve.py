"""G4: committee reserved sync permits under a public Sybil flood (D2).

Python counterpart of examples/skill/g4-reserve.lang.
"""

from dataclasses import dataclass, replace
from enum import Enum, auto


@dataclass(frozen=True)
class BlsPublicKey:
    key: int


class PeerTier(Enum):
    COMMITTEE = auto()
    PUBLIC = auto()


class PermitSource(Enum):
    NONE = auto()
    RESERVE = auto()
    PUBLIC = auto()


Reserves = tuple[tuple[BlsPublicKey, int], ...]


@dataclass(frozen=True)
class ReservedPool:
    public_free: int
    per_key: int
    reserves: Reserves = ()


@dataclass(frozen=True)
class PoolOut:
    state: ReservedPool
    permit: PermitSource


def reserve_free(full: int, key: BlsPublicKey, reserves: Reserves) -> int:
    """The free permits of a key; a key that is not in the list has its full reserve."""
    return next((free for owner, free in reserves if owner == key), full)


def reserve_set(key: BlsPublicKey, value: int, reserves: Reserves) -> Reserves:
    """Set the first entry of a key in place, or add the entry at the end."""
    index = next((i for i, (owner, _) in enumerate(reserves) if owner == key), None)
    if index is None:
        return reserves + ((key, value),)
    return reserves[:index] + ((key, value),) + reserves[index + 1 :]


def pool_take_public(pool: ReservedPool) -> PoolOut:
    if pool.public_free == 0:
        return PoolOut(pool, PermitSource.NONE)
    return PoolOut(replace(pool, public_free=pool.public_free - 1), PermitSource.PUBLIC)


def pool_touch(key: BlsPublicKey, pool: ReservedPool) -> ReservedPool:
    free = reserve_free(pool.per_key, key, pool.reserves)
    return replace(pool, reserves=reserve_set(key, free, pool.reserves))


def pool_take_reserve(key: BlsPublicKey, pool: ReservedPool) -> PoolOut:
    free = reserve_free(pool.per_key, key, pool.reserves)
    if free == 0:
        return pool_take_public(pool_touch(key, pool))
    return PoolOut(replace(pool, reserves=reserve_set(key, free - 1, pool.reserves)), PermitSource.RESERVE)


def pool_try_acquire(key: BlsPublicKey, tier: PeerTier, pool: ReservedPool) -> PoolOut:
    """A committee key takes from its own reserve first; a public key only from the public share."""
    if tier is PeerTier.COMMITTEE:
        return pool_take_reserve(key, pool)
    return pool_take_public(pool)


def sync_reserve_flag(source: PermitSource) -> int:
    return int(source is PermitSource.RESERVE)


def main() -> None:
    first = pool_try_acquire(BlsPublicKey(1), PeerTier.PUBLIC, ReservedPool(2, 1)).state
    flood_pool = pool_try_acquire(BlsPublicKey(2), PeerTier.PUBLIC, first).state
    public_free_after_flood = flood_pool.public_free
    committee_granted = sync_reserve_flag(
        pool_try_acquire(BlsPublicKey(3), PeerTier.COMMITTEE, flood_pool).permit
    )
    if public_free_after_flood != 0:
        raise SystemExit("g4: law d2PublicDrained failed")
    if committee_granted != 1:
        raise SystemExit("g4: law d2CommitteeKept failed")
    print(public_free_after_flood)
    print(committee_granted)


if __name__ == "__main__":
    main()
