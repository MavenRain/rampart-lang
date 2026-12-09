//! G5: stale Kademlia record rejection without store mutation (E3, O1).
//! Rust counterpart of examples/skill/g5-freshness.lang.
#![allow(dead_code)]

use std::process::ExitCode;

#[derive(Clone, Copy)]
struct Params {
    banned_per_ip: u64,
    peer_exchange: u64,
    established: u64,
    privileged_reserve: u64,
    per_public_peer: u64,
    permits_per_peer: u64,
    epoch_streams: u64,
    committee_streams: u64,
    batch_digests: u64,
    sync_frame: u64,
    gossip_transmit: u64,
    kad_records: u64,
    future_skew_secs: u64,
    ticks_per_second: u64,
    ban_ticks: u64,
    reconnect_ticks: u64,
    committee_size: u64,
    fault_bound: u64,
    step_window: u64,
}

impl Params {
    /// The record at a tick rate. None when a tick duration is past the
    /// u64 range.
    fn at(rate: u64, ban_secs: u64, reconnect_secs: u64, n: u64, f: u64, w: u64) -> Option<Self> {
        ban_secs.checked_mul(rate).and_then(|ban_ticks| {
            reconnect_secs.checked_mul(rate).map(|reconnect_ticks| Self {
                banned_per_ip: 1,
                peer_exchange: 128,
                established: 128,
                privileged_reserve: 50,
                per_public_peer: 2,
                permits_per_peer: 2,
                epoch_streams: 5,
                committee_streams: 1,
                batch_digests: 500,
                sync_frame: 4 * 1024 * 1024,
                gossip_transmit: 24579,
                kad_records: 1024,
                future_skew_secs: 300,
                ticks_per_second: rate,
                ban_ticks,
                reconnect_ticks,
                committee_size: n,
                fault_bound: f,
                step_window: w,
            })
        })
    }

    fn stamp_ceiling(&self, observed: u64) -> u64 {
        observed.saturating_add(self.future_skew_secs)
    }

    /// The local clock in seconds at a tick. A rate of 0 gives 0.
    fn record_observed(&self, tick: u64) -> u64 {
        if self.ticks_per_second == 0 {
            0
        } else {
            tick / self.ticks_per_second
        }
    }
}

#[derive(Clone, Copy)]
struct RecordStamp {
    signed: u64,
    effective: u64,
}

impl RecordStamp {
    fn admit(params: &Params, signed: u64, observed: u64) -> Self {
        Self { signed, effective: signed.min(params.stamp_ceiling(observed)) }
    }

    fn is_clamped(self) -> bool {
        self.signed > self.effective
    }

    /// A clamped admission gets the ceiling 0.
    fn legacy(params: &Params, signed: u64, observed: u64) -> Self {
        let admitted = Self::admit(params, signed, observed);
        if admitted.is_clamped() {
            Self { signed, effective: 0 }
        } else {
            admitted
        }
    }

    fn normalize(self, params: &Params, observed: u64) -> Self {
        let ceiling = params.stamp_ceiling(observed);
        match () {
            () if self.signed <= ceiling => Self { signed: self.signed, effective: self.signed },
            () if self.effective <= ceiling => self,
            () => Self::legacy(params, self.signed, observed),
        }
    }

    fn supersedes_norm(self, params: &Params, observed: u64, candidate: u64) -> bool {
        if self.is_clamped() {
            candidate <= params.stamp_ceiling(observed)
                || candidate > self.signed
                || self.effective <= observed
        } else {
            candidate > self.signed
        }
    }

    /// An equal signed time never supersedes.
    fn supersedes(self, params: &Params, observed: u64, cached: Self) -> bool {
        self.signed != cached.signed
            && cached.normalize(params, observed).supersedes_norm(params, observed, self.signed)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct RecordKey(u64);

#[derive(Clone, Copy)]
struct RecordLimits {
    value_bytes: u64,
    pending: u64,
    interval: u64,
}

enum RecordRetention {
    All,
    Owners { keys: Vec<RecordKey>, cap: u64 },
}

impl RecordRetention {
    fn retains(&self, key: RecordKey) -> bool {
        match self {
            Self::All => true,
            Self::Owners { keys, .. } => keys.contains(&key),
        }
    }

    fn put_cap(&self, params: &Params) -> u64 {
        match self {
            Self::All => params.kad_records,
            Self::Owners { cap, .. } => *cap,
        }
    }
}

#[derive(Clone, Copy)]
struct KadRecord {
    key: RecordKey,
    value: u64,
    bytes: u64,
}

#[derive(Clone, Copy)]
struct KadEntry {
    record: KadRecord,
    stamp: RecordStamp,
}

#[derive(Clone)]
struct KadStore(Vec<KadEntry>);

impl KadStore {
    fn get(&self, key: RecordKey) -> Option<KadEntry> {
        self.0.iter().copied().find(|entry| entry.record.key == key)
    }

    fn has(&self, key: RecordKey) -> bool {
        self.get(key).is_some()
    }

    fn len(&self) -> u64 {
        self.0.iter().fold(0, |count: u64, _| count.saturating_add(1))
    }

    /// Replace the row of the key in place, or add the entry at the end.
    fn set(&self, entry: KadEntry) -> Self {
        let replaced = self
            .0
            .iter()
            .map(|row| if row.record.key == entry.record.key { entry } else { *row });
        if self.has(entry.record.key) {
            Self(replaced.collect())
        } else {
            Self(self.0.iter().copied().chain(std::iter::once(entry)).collect())
        }
    }

    /// The cap refuses a new key that is not the own key when the count
    /// is at the cap.
    fn is_full(&self, cap: u64, own: RecordKey, record: KadRecord) -> bool {
        !self.has(record.key) && record.key != own && cap <= self.len()
    }

    /// The stored stamp when the stored value is the same, else the stamp
    /// of the put.
    fn keep_stamp(&self, record: KadRecord, stamp: RecordStamp) -> RecordStamp {
        self.get(record.key)
            .filter(|entry| entry.record.value == record.value)
            .map_or(stamp, |entry| entry.stamp)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KadVerdict {
    Stored,
    Older,
    MaxRecords,
    ValueTooLarge,
}

impl KadVerdict {
    fn as_str(self) -> &'static str {
        match self {
            Self::Stored => "kadStored",
            Self::Older => "kadOlder",
            Self::MaxRecords => "kadMaxRecords",
            Self::ValueTooLarge => "kadValueTooLarge",
        }
    }
}

struct KadPut {
    store: KadStore,
    verdict: KadVerdict,
}

impl KadPut {
    fn refused(store: &KadStore, verdict: KadVerdict) -> Self {
        Self { store: store.clone(), verdict }
    }
}

enum RecordFreshness {
    Newer,
    Identical,
    Older,
}

struct KadNode {
    params: Params,
    limits: RecordLimits,
    retention: RecordRetention,
    own: RecordKey,
}

impl KadNode {
    /// The store changes only with the verdict Stored.
    fn put(&self, record: KadRecord, stamp: RecordStamp, store: &KadStore) -> KadPut {
        match () {
            () if !self.retention.retains(record.key) => {
                KadPut::refused(store, KadVerdict::MaxRecords)
            }
            () if self.limits.value_bytes <= record.bytes => {
                KadPut::refused(store, KadVerdict::ValueTooLarge)
            }
            () if store.is_full(self.retention.put_cap(&self.params), self.own, record) => {
                KadPut::refused(store, KadVerdict::MaxRecords)
            }
            () => KadPut {
                store: store.set(KadEntry { record, stamp: store.keep_stamp(record, stamp) }),
                verdict: KadVerdict::Stored,
            },
        }
    }

    fn freshness(
        &self,
        observed: u64,
        record: KadRecord,
        incoming: RecordStamp,
        store: &KadStore,
    ) -> RecordFreshness {
        store.get(record.key).map_or(RecordFreshness::Newer, |entry| match () {
            () if entry.record.value == record.value => RecordFreshness::Identical,
            () if incoming.supersedes(&self.params, observed, entry.stamp) => RecordFreshness::Newer,
            () => RecordFreshness::Older,
        })
    }

    /// The freshness check in front of the put: an older record does not
    /// change the store.
    fn accept(
        &self,
        tick: u64,
        incoming: RecordStamp,
        record: KadRecord,
        store: &KadStore,
    ) -> KadPut {
        match self.freshness(self.params.record_observed(tick), record, incoming, store) {
            RecordFreshness::Newer | RecordFreshness::Identical => self.put(record, incoming, store),
            RecordFreshness::Older => KadPut::refused(store, KadVerdict::Older),
        }
    }
}

fn main() -> ExitCode {
    let stale_step = Params::at(1, 1800, 600, 4, 1, 1).map(|params| {
        let node = KadNode {
            params,
            limits: RecordLimits { value_bytes: 65536, pending: 39, interval: 30 },
            retention: RecordRetention::All,
            own: RecordKey(1),
        };
        let cached = KadEntry {
            record: KadRecord { key: RecordKey(2), value: 11, bytes: 64 },
            stamp: RecordStamp::admit(&params, 900, 1000),
        };
        node.accept(
            1000,
            RecordStamp::admit(&params, 800, 1000),
            KadRecord { key: RecordKey(2), value: 22, bytes: 64 },
            &KadStore(vec![cached]),
        )
    });
    let stale_verdict = stale_step.as_ref().map(|put| put.verdict);
    let store_len_after_stale = stale_step.as_ref().map(|put| put.store.len());
    let laws = [
        ("e3StaleRejected", stale_verdict == Some(KadVerdict::Older)),
        ("o1StoreKept", store_len_after_stale == Some(1)),
    ];
    laws.iter().find(|(_, holds)| !holds).map_or_else(
        || {
            println!(
                "{}",
                stale_verdict.map_or_else(|| "none".to_string(), |v| format!("some {}", v.as_str()))
            );
            println!(
                "{}",
                store_len_after_stale.map_or_else(|| "none".to_string(), |n| n.to_string())
            );
            ExitCode::SUCCESS
        },
        |(name, _)| {
            eprintln!("g5: law {name} failed");
            ExitCode::FAILURE
        },
    )
}
