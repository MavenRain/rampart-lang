"""G1: opaque PeerId equality and role penalty exemption (P1).

Python counterpart of examples/skill/g1-policy.lang.
"""

from dataclasses import dataclass, replace
from enum import Enum, auto


@dataclass(frozen=True)
class PeerId:
    raw: int


def flag_sum(flag: bool) -> str:
    return "inl unit" if flag else "inr unit"


def same_peer(a: PeerId, b: PeerId) -> str:
    return flag_sum(a == b)


class LoadPenalty(Enum):
    TIMEOUT = auto()
    SLOW_PEER = auto()
    STREAM_RATE_LIMIT = auto()
    KADEMLIA_RATE_LIMIT = auto()
    KADEMLIA_FLOOD = auto()


class ProtocolPenalty(Enum):
    MILD = auto()
    MEDIUM = auto()
    SEVERE = auto()
    FATAL = auto()


Penalty = ProtocolPenalty | LoadPenalty


def penalty_is_load(pen: Penalty) -> bool:
    return isinstance(pen, LoadPenalty)


@dataclass(frozen=True)
class PeerPolicy:
    admission_authorized: bool = False
    retention_protected: bool = False
    load_scoring_exempt: bool = False
    protocol_scoring_exempt: bool = False
    record_budget_exempt: bool = False


class TrustBasis(Enum):
    BOOTSTRAP = auto()
    OPERATOR = auto()
    VALIDATOR = auto()


def policy_grant(policy: PeerPolicy, basis: TrustBasis) -> PeerPolicy:
    if basis is TrustBasis.BOOTSTRAP:
        return replace(policy, admission_authorized=True, record_budget_exempt=True)
    if basis is TrustBasis.OPERATOR:
        return replace(
            policy,
            admission_authorized=True,
            retention_protected=True,
            load_scoring_exempt=True,
            record_budget_exempt=True,
        )
    return PeerPolicy(True, True, True, True, True)


def policy_of_basis(basis: TrustBasis) -> PeerPolicy:
    return policy_grant(PeerPolicy(), basis)


def policy_applies_flag(policy: PeerPolicy, pen: Penalty) -> bool:
    if policy.protocol_scoring_exempt:
        return False
    return not (penalty_is_load(pen) and policy.load_scoring_exempt)


def policy_applies(policy: PeerPolicy, pen: Penalty) -> str:
    return flag_sum(policy_applies_flag(policy, pen))


def main() -> None:
    validator_applies = policy_applies(policy_of_basis(TrustBasis.VALIDATOR), ProtocolPenalty.MILD)
    bootstrap_applies = policy_applies(policy_of_basis(TrustBasis.BOOTSTRAP), ProtocolPenalty.MILD)
    if validator_applies != "inr unit":
        raise SystemExit("g1: law p1ValidatorExempt failed")
    if bootstrap_applies != "inl unit":
        raise SystemExit("g1: law p1BootstrapPenalized failed")
    print(validator_applies)
    print(bootstrap_applies)


if __name__ == "__main__":
    main()
