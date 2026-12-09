"""G2: score and penalty-history laws (A1).

Python counterpart of examples/skill/g2-lockout.lang.
"""

from dataclasses import dataclass
from enum import Enum, auto

NAT_TOP = 2**64 - 1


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


class PenaltyHistory(Enum):
    LOAD_ONLY = auto()
    PROTOCOL = auto()


def history_record(history: PenaltyHistory, pen: Penalty) -> PenaltyHistory:
    return history if penalty_is_load(pen) else PenaltyHistory.PROTOCOL


def history_merge(a: PenaltyHistory, b: PenaltyHistory) -> PenaltyHistory:
    return b if a is PenaltyHistory.LOAD_ONLY else PenaltyHistory.PROTOCOL


def permits_forgiveness(history: PenaltyHistory) -> str:
    return "inl unit" if history is PenaltyHistory.LOAD_ONLY else "inr unit"


@dataclass(frozen=True)
class ScoreParams:
    score_scale: int
    default_score: int
    max_score: int
    min_score: int
    halflife_ticks: int
    min_score_before_disconnect: int
    min_score_before_ban: int


def score_params_default(rate: int, scale: int) -> ScoreParams | None:
    """The default config at a tick rate and a scale; None past the Nat range."""
    halflife_ticks = 300 * rate
    if max(100 * scale, halflife_ticks) > NAT_TOP:
        return None
    return ScoreParams(scale, 0, 100 * scale, -100 * scale, halflife_ticks, -20 * scale, -50 * scale)


@dataclass(frozen=True)
class Score:
    telcoin_score: int
    aggregate_score: int
    last_updated: int


def score_new(config: ScoreParams, tick: int) -> Score:
    return Score(config.default_score, config.default_score, tick)


def score_reset_to_max(config: ScoreParams, tick: int) -> Score:
    return Score(config.max_score, config.max_score, tick)


def check_laws() -> None:
    if not all(
        permits_forgiveness(history_record(history, ProtocolPenalty.MILD)) == "inr unit"
        for history in PenaltyHistory
    ):
        raise SystemExit("g2: law a1ProtocolNoForgive failed")
    if not all(
        history_merge(PenaltyHistory.PROTOCOL, history) is PenaltyHistory.PROTOCOL
        for history in PenaltyHistory
    ):
        raise SystemExit("g2: law a1MergeProtocolSticky failed")
    config = score_params_default(1, 1000)
    if config is None:
        raise SystemExit("g2: the default score config is out of range")
    score = score_new(config, 7)
    if score_reset_to_max(config, score.last_updated).telcoin_score != config.max_score:
        raise SystemExit("g2: law a1ResetScoreMax failed")


def main() -> None:
    check_laws()
    print(permits_forgiveness(history_record(PenaltyHistory.LOAD_ONLY, LoadPenalty.TIMEOUT)))
    print(permits_forgiveness(history_record(PenaltyHistory.LOAD_ONLY, ProtocolPenalty.MILD)))


if __name__ == "__main__":
    main()
