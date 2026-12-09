//! G1: opaque PeerId equality and role penalty exemption (P1).
//! Rust counterpart of examples/skill/g1-policy.lang.
#![allow(dead_code)]

use std::process::ExitCode;

#[derive(Clone, Copy, PartialEq, Eq)]
struct PeerId(u64);

#[derive(Clone, Copy, PartialEq, Eq)]
enum UnitSum {
    Inl,
    Inr,
}

impl UnitSum {
    fn from_flag(flag: bool) -> Self {
        if flag {
            Self::Inl
        } else {
            Self::Inr
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Inl => "inl unit",
            Self::Inr => "inr unit",
        }
    }
}

fn same_peer(a: PeerId, b: PeerId) -> UnitSum {
    UnitSum::from_flag(a == b)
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

#[derive(Clone, Copy, Default)]
struct PeerPolicy {
    admission_authorized: bool,
    retention_protected: bool,
    load_scoring_exempt: bool,
    protocol_scoring_exempt: bool,
    record_budget_exempt: bool,
}

#[derive(Clone, Copy)]
enum TrustBasis {
    Bootstrap,
    Operator,
    Validator,
}

impl PeerPolicy {
    /// The grants are a chain: Bootstrap, then Operator, then Validator.
    fn grant(self, basis: TrustBasis) -> Self {
        match basis {
            TrustBasis::Bootstrap => Self {
                admission_authorized: true,
                record_budget_exempt: true,
                ..self
            },
            TrustBasis::Operator => Self {
                admission_authorized: true,
                retention_protected: true,
                load_scoring_exempt: true,
                record_budget_exempt: true,
                ..self
            },
            TrustBasis::Validator => Self {
                admission_authorized: true,
                retention_protected: true,
                load_scoring_exempt: true,
                protocol_scoring_exempt: true,
                record_budget_exempt: true,
            },
        }
    }

    fn of_basis(basis: TrustBasis) -> Self {
        Self::default().grant(basis)
    }

    /// Protocol scoring applies, and the penalty is not a load penalty or
    /// load scoring applies.
    fn applies_flag(self, penalty: Penalty) -> bool {
        !self.protocol_scoring_exempt && !(penalty.is_load() && self.load_scoring_exempt)
    }

    fn applies(self, penalty: Penalty) -> UnitSum {
        UnitSum::from_flag(self.applies_flag(penalty))
    }
}

fn main() -> ExitCode {
    let validator_applies = PeerPolicy::of_basis(TrustBasis::Validator).applies(Penalty::Mild);
    let bootstrap_applies = PeerPolicy::of_basis(TrustBasis::Bootstrap).applies(Penalty::Mild);
    let laws = [
        ("p1ValidatorExempt", validator_applies == UnitSum::Inr),
        ("p1BootstrapPenalized", bootstrap_applies == UnitSum::Inl),
    ];
    laws.iter().find(|(_, holds)| !holds).map_or_else(
        || {
            println!("{}", validator_applies.as_str());
            println!("{}", bootstrap_applies.as_str());
            ExitCode::SUCCESS
        },
        |(name, _)| {
            eprintln!("g1: law {name} failed");
            ExitCode::FAILURE
        },
    )
}
