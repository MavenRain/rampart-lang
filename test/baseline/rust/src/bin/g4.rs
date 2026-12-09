//! G4: committee reserved sync permits under a public Sybil flood (D2).
//! Rust counterpart of examples/skill/g4-reserve.lang.
#![allow(dead_code)]

use std::process::ExitCode;

#[derive(Clone, Copy, PartialEq, Eq)]
struct BlsPublicKey(u64);

#[derive(Clone, Copy)]
enum PeerTier {
    Committee,
    Public,
}

#[derive(Clone, Copy)]
enum PermitSource {
    None,
    Reserve,
    Public,
}

type Reserves = [(BlsPublicKey, u64)];

/// The free permits of a key. A key that is not in the list has its full
/// reserve free.
fn reserve_free(full: u64, key: BlsPublicKey, reserves: &Reserves) -> u64 {
    reserves
        .iter()
        .find(|(owner, _)| *owner == key)
        .map_or(full, |(_, free)| *free)
}

/// Set the first entry of a key in place, or add the entry at the end.
fn reserve_set(key: BlsPublicKey, value: u64, reserves: &Reserves) -> Vec<(BlsPublicKey, u64)> {
    reserves.iter().position(|(owner, _)| *owner == key).map_or_else(
        || reserves.iter().copied().chain(std::iter::once((key, value))).collect(),
        |at| {
            reserves
                .iter()
                .enumerate()
                .map(|(i, &(owner, free))| if i == at { (owner, value) } else { (owner, free) })
                .collect()
        },
    )
}

struct ReservedPool {
    public_free: u64,
    per_key: u64,
    reserves: Vec<(BlsPublicKey, u64)>,
}

struct PoolOut {
    state: ReservedPool,
    permit: PermitSource,
}

impl ReservedPool {
    fn new(public_free: u64, per_key: u64) -> Self {
        Self { public_free, per_key, reserves: Vec::new() }
    }

    fn take_public(self) -> PoolOut {
        if self.public_free == 0 {
            PoolOut { state: self, permit: PermitSource::None }
        } else {
            PoolOut {
                state: Self { public_free: self.public_free - 1, ..self },
                permit: PermitSource::Public,
            }
        }
    }

    /// Make the reserve of a key on first use.
    fn touch(self, key: BlsPublicKey) -> Self {
        let free = reserve_free(self.per_key, key, &self.reserves);
        Self { reserves: reserve_set(key, free, &self.reserves), ..self }
    }

    fn take_reserve(self, key: BlsPublicKey) -> PoolOut {
        let free = reserve_free(self.per_key, key, &self.reserves);
        if free == 0 {
            self.touch(key).take_public()
        } else {
            PoolOut {
                state: Self { reserves: reserve_set(key, free - 1, &self.reserves), ..self },
                permit: PermitSource::Reserve,
            }
        }
    }

    /// A committee key takes from its own reserve first, then from the
    /// public share. A public key takes only from the public share.
    fn try_acquire(self, key: BlsPublicKey, tier: PeerTier) -> PoolOut {
        match tier {
            PeerTier::Committee => self.take_reserve(key),
            PeerTier::Public => self.take_public(),
        }
    }
}

fn sync_reserve_flag(source: PermitSource) -> u8 {
    match source {
        PermitSource::Reserve => 1,
        PermitSource::None | PermitSource::Public => 0,
    }
}

fn main() -> ExitCode {
    let flood_pool = ReservedPool::new(2, 1)
        .try_acquire(BlsPublicKey(1), PeerTier::Public)
        .state
        .try_acquire(BlsPublicKey(2), PeerTier::Public)
        .state;
    let public_free_after_flood = flood_pool.public_free;
    let committee_granted =
        sync_reserve_flag(flood_pool.try_acquire(BlsPublicKey(3), PeerTier::Committee).permit);
    let laws = [
        ("d2PublicDrained", public_free_after_flood == 0),
        ("d2CommitteeKept", committee_granted == 1),
    ];
    laws.iter().find(|(_, holds)| !holds).map_or_else(
        || {
            println!("{public_free_after_flood}");
            println!("{committee_granted}");
            ExitCode::SUCCESS
        },
        |(name, _)| {
            eprintln!("g4: law {name} failed");
            ExitCode::FAILURE
        },
    )
}
