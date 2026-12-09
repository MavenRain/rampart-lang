//! G3: sync frame caps (D1, O1).
//! Rust counterpart of examples/skill/g3-frame.lang.
#![allow(dead_code)]

use std::process::ExitCode;

const FRAME_HEAD_BYTES: u64 = 8;
const SNAP_INPUT_MAX: u64 = 4_294_967_295;
const MAX_SYNC_REQUEST_FRAME_SIZE: u64 = 4 * 1024 * 1024;

#[derive(Clone, Copy)]
struct FrameHead {
    raw: u64,
    body: u64,
}

/// max_compress_len of the snap crate: 32 + n + n / 6.
fn frame_body_sum(n: u64) -> u64 {
    32u64.saturating_add(n.saturating_add(n / 6))
}

fn frame_body_cap(n: u64) -> u64 {
    let sum = frame_body_sum(n);
    if sum <= SNAP_INPUT_MAX {
        sum
    } else {
        0
    }
}

fn frame_wire_cap(limit: u64) -> u64 {
    FRAME_HEAD_BYTES.saturating_add(frame_body_cap(limit))
}

fn frame_raw_flag(limit: u64, head: FrameHead) -> u8 {
    u8::from(head.raw <= limit)
}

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
                sync_frame: MAX_SYNC_REQUEST_FRAME_SIZE,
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
}

fn show_option(value: Option<u64>) -> String {
    value.map_or_else(|| "none".to_string(), |n| n.to_string())
}

fn main() -> ExitCode {
    let wire_cap_60 = frame_wire_cap(60);
    let oversized_allowed = frame_raw_flag(60, FrameHead { raw: 61, body: 0 });
    let sync_limit = Params::at(1, 1800, 600, 4, 1, 1).map(|p| p.sync_frame);
    let laws = [
        ("d1WireCap60", wire_cap_60 == 110),
        ("o1OversizedRejected", oversized_allowed == 0),
    ];
    laws.iter().find(|(_, holds)| !holds).map_or_else(
        || {
            println!("{wire_cap_60}");
            println!("{oversized_allowed}");
            println!("{}", show_option(sync_limit));
            ExitCode::SUCCESS
        },
        |(name, _)| {
            eprintln!("g3: law {name} failed");
            ExitCode::FAILURE
        },
    )
}
