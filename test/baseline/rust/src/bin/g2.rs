//! G2: score and penalty-history laws (A1).
//! Rust counterpart of examples/skill/g2-lockout.lang.
#![allow(dead_code)]

use std::process::ExitCode;

#[derive(Clone, Copy, PartialEq, Eq)]
enum UnitSum {
    Inl,
    Inr,
}

impl UnitSum {
    fn as_str(self) -> &'static str {
        match self {
            Self::Inl => "inl unit",
            Self::Inr => "inr unit",
        }
    }
}

#[derive(Clone, Copy)]
enum LoadPenalty {
    Timeout,
    SlowPeer,
    StreamRateLimit,
    KademliaRateLimit,
    KademliaFlood,
}

#[derive(Clone, Copy)]
enum Penalty {
    Mild,
    Medium,
    Severe,
    Fatal,
    Load(LoadPenalty),
}

impl Penalty {
    fn is_load(self) -> bool {
        match self {
            Self::Mild | Self::Medium | Self::Severe | Self::Fatal => false,
            Self::Load(_) => true,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PenaltyHistory {
    LoadOnly,
    Protocol,
}

impl PenaltyHistory {
    /// A penalty that is not a load penalty gives Protocol.
    fn record(self, penalty: Penalty) -> Self {
        if penalty.is_load() {
            self
        } else {
            Self::Protocol
        }
    }

    /// Protocol wins.
    fn merge(self, other: Self) -> Self {
        match self {
            Self::LoadOnly => other,
            Self::Protocol => Self::Protocol,
        }
    }

    fn permits_forgiveness(self) -> UnitSum {
        match self {
            Self::LoadOnly => UnitSum::Inl,
            Self::Protocol => UnitSum::Inr,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Signed {
    negative: bool,
    magnitude: u64,
}

impl Signed {
    fn plus(magnitude: u64) -> Self {
        Self { negative: false, magnitude }
    }

    fn minus(magnitude: u64) -> Self {
        Self { negative: true, magnitude }
    }

    fn scale(self, scale: u64) -> Option<Self> {
        self.magnitude.checked_mul(scale).map(|magnitude| Self { magnitude, ..self })
    }
}

#[derive(Clone, Copy)]
struct ScoreParams {
    score_scale: u64,
    default_score: Signed,
    max_score: Signed,
    min_score: Signed,
    halflife_ticks: u64,
    min_score_before_disconnect: Signed,
    min_score_before_ban: Signed,
}

impl ScoreParams {
    /// The default config at a tick rate and a scale. None when a scaled
    /// value is past the u64 range.
    fn default_at(rate: u64, scale: u64) -> Option<Self> {
        10u64.checked_mul(scale)?;
        Some(Self {
            score_scale: scale,
            default_score: Signed::plus(0).scale(scale)?,
            max_score: Signed::plus(100).scale(scale)?,
            min_score: Signed::minus(100).scale(scale)?,
            halflife_ticks: 300u64.checked_mul(rate)?,
            min_score_before_disconnect: Signed::minus(20).scale(scale)?,
            min_score_before_ban: Signed::minus(50).scale(scale)?,
        })
    }
}

#[derive(Clone, Copy)]
struct Score {
    telcoin_score: Signed,
    aggregate_score: Signed,
    last_updated: u64,
}

impl Score {
    fn new(config: ScoreParams, tick: u64) -> Self {
        Self {
            telcoin_score: config.default_score,
            aggregate_score: config.default_score,
            last_updated: tick,
        }
    }

    fn reset_to_max(config: ScoreParams, tick: u64) -> Self {
        Self {
            telcoin_score: config.max_score,
            aggregate_score: config.max_score,
            last_updated: tick,
        }
    }
}

fn main() -> ExitCode {
    let histories = [PenaltyHistory::LoadOnly, PenaltyHistory::Protocol];
    let load_forgiven = PenaltyHistory::LoadOnly
        .record(Penalty::Load(LoadPenalty::Timeout))
        .permits_forgiveness();
    let protocol_forgiven = PenaltyHistory::LoadOnly.record(Penalty::Mild).permits_forgiveness();
    let laws = [
        (
            "a1ProtocolNoForgive",
            histories
                .iter()
                .all(|h| h.record(Penalty::Mild).permits_forgiveness() == UnitSum::Inr),
        ),
        (
            "a1MergeProtocolSticky",
            histories
                .iter()
                .all(|h| PenaltyHistory::Protocol.merge(*h) == PenaltyHistory::Protocol),
        ),
        (
            "a1ResetScoreMax",
            ScoreParams::default_at(1, 1000).is_some_and(|config| {
                let score = Score::new(config, 7);
                Score::reset_to_max(config, score.last_updated).telcoin_score == config.max_score
            }),
        ),
    ];
    laws.iter().find(|(_, holds)| !holds).map_or_else(
        || {
            println!("{}", load_forgiven.as_str());
            println!("{}", protocol_forgiven.as_str());
            ExitCode::SUCCESS
        },
        |(name, _)| {
            eprintln!("g2: law {name} failed");
            ExitCode::FAILURE
        },
    )
}
