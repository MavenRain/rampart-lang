# Token baseline (S20)

This file compares the tokens of the worked examples G1 to G5 in
rampart-lang, Python, and Rust (`Q-S0-36 (a)`, `Q-S20-1` to `Q-S20-6 (a)`).
The numbers in this file are an offline estimate: `ceil(bytes / 4)` of each
file, labeled "estimate". An estimate is a byte ratio, not a tokenizer
count. The API route (`make tokens`: `POST /v1/messages/count_tokens` with
the newest Claude model) is in `Makefile` and is not run in S20, because no
API Console key is available. `make check` verifies the 15 file hashes and
the estimate block in this file offline, with no key and no network.

Status: 2026-12-08; offline estimate from `build/tokcount --estimate`;
equal outputs of the 5 Python and the 5 Rust programs verified on that
date (`token outputs: 10 of 10`); API route not run. The Rust files are
now fixed text: they are counted, but not compiled and not run.

## The task

Each G is one worked example of `skills/rampart-lang/SKILL.md`. G1 and G2
run in guest mode (no `--kit`). G3 to G5 run in kit mode (`--kit`). The 3
programs of a G do the same task and print the same lines:

| G | task | eval rows |
| :--- | :--- | :--- |
| G1 | role-policy check for validator and bootstrap penalties (guest mode) | `validatorApplies`, `bootstrapApplies` |
| G2 | penalty-history forgiveness and score reset laws (guest mode) | `loadForgiven`, `protocolForgiven` |
| G3 | frame wire cap and sync frame limit (`--kit`) | `wireCap60`, `oversizedAllowed`, `syncLimit` |
| G4 | public Sybil flood and committee reserve permit (`--kit`) | `publicFreeAfterFlood`, `committeeGranted` |
| G5 | stale Kademlia record put and store length check (`--kit`) | `staleVerdict`, `storeLenAfterStale` |

## The files

- `examples/skill/g1-policy.lang` to `g5-freshness.lang`: the rampart-lang
  programs. G1 and G2 run in guest mode; G3 to G5 run with `--kit`. The
  count is of the `.lang` file only: `kit.txt` is a 3-line list of file
  names, and `domain/domain.lang` is the pinned standard library of the
  language, parallel to the Python and Rust standard libraries (`Q-S20-1
  (a)`).
- `test/baseline/g1-policy.py` to `g5-freshness.py`: the same tasks in
  Python, with the standard library only (`Q-S20-3 (a)`).
- `test/baseline/rust/src/bin/g1.rs` to `g5.rs`: the same tasks in Rust,
  1 crate with 5 bins, `std` only, and 0 external dependencies (`Q-S20-4
  (a)`). `Cargo.lock` pins the crate.

Each Python and each Rust program checks the laws of its G and then prints
the eval lines of its G in the `SKILL.md` order. The lines must be equal,
byte for byte, to the output of `langc eval` (`langc --kit eval` for G3 to
G5). `make check-baseline` checks this offline for the Python programs and
prints `token outputs: 5 of 5`. `make tokens` runs `check-baseline` before
it sends any request (`Q-S20-5 (a)`). The outputs of the Rust programs were
last compared on 2026-12-08. The SHA-256 rows below pin the Rust files:
`make check` refuses a changed file.

## The method

- Estimate: `build/tokcount --estimate` reads the full text of each file,
  comments included. The estimate of a file is `ceil(bytes / 4)`, that is
  `(bytes + 3) / 4` in integers (`Q-S20-2 (a)`, `Q-S20-6 (a)`). It needs no
  key and no network. An estimate is not a tokenizer count: it has no model
  and no message frame.
- Request (the API route): `POST /v1/messages/count_tokens` with 1 user
  message. The message is the full text of 1 file, comments included. The
  reply is `{"input_tokens": N}`.
- Model (the API route): the model with the newest `created_at` in the
  reply of `GET /v1/models?limit=1000` on the run date.
- Frame (the API route): N includes the tokens of the message frame. Thus
  `make tokens` also counts a fixed 1-byte message, `x`. The net count of a
  file is N minus the count of that message.
- Ratios: each ratio divides 2 estimates now (2 net counts on the API
  route), half up, with 2 decimals. One line gives each Python file and
  each Rust file over the rampart-lang file of the same G. The last 2
  lines give the sum of each language over the sum of the 5 rampart-lang
  files. Each file is a full alternative, thus the table has no total row.
- Hashes: the SHA-256 of each counted file. `make check` runs
  `build/tokcount --check docs/TOKEN-BASELINE.md`. Each hash in the table
  must be the hash of the file now. `make check` also compares the lines
  between the markers with the output of `build/tokcount --estimate`. Thus
  a changed program fails the gate until a new estimate block replaces the
  old one.

## The run

The offline estimate: from the repo root, with no key and no network:

```
build/tokcount --estimate
```

The output is the block between the markers below, byte for byte.

The offline equal-output check (requires `python3`, no key and no
network):

```
make check-baseline
```

The API route (not run; it needs an API Console key): from the repo root,
outside the sandbox, with `ANTHROPIC_API_KEY` set:

```
make tokens
```

The rule does these 6 steps:

1. It checks that `ANTHROPIC_API_KEY` is set and that `curl` is present.
2. It runs `make check-baseline` (checks that the 5 Python programs match
   `langc eval`; it does not compile or run the Rust files).
3. It gets the model list (`GET /v1/models?limit=1000`) and selects the
   model (`build/tokcount --model`).
4. It builds 16 request bodies with `build/tokcount --request` (1 for the
   frame message `x` and 1 for each of the 15 counted files).
5. It sends 16 `POST /v1/messages/count_tokens` requests and keeps each
   reply in `build/tokens/`.
6. It writes the table with `build/tokcount --table build/tokens`.

Now the lines between the markers below come from `build/tokcount
--estimate`. On the API route, step 6 replaces them.

## The table

Model: none (an offline estimate). Date: 2026-12-08.

<!-- tokcount begin -->
| file | bytes | estimate | sha256 |
| :--- | ---: | ---: | :--- |
| examples/skill/g1-policy.lang | 751 | 188 | e5dd1851b4baa228b1f02f6a13562307f2b16bc8da74fd6d700fe0c0aaca817a |
| test/baseline/g1-policy.py | 2567 | 642 | 2bf5a6d6198ffd9e5a224dbdb0df25cb5cefd4d8273150f2f77e8010212e3f34 |
| test/baseline/rust/src/bin/g1.rs | 3493 | 874 | 1dbd9eb2250617dad401aaaf4f3bbbbea5f31ba11094219c5d68a606f49b2336 |
| examples/skill/g2-lockout.lang | 853 | 214 | 1bb92c0ce815d7248260ce83581bea47dda40a4845bfa47d414bd5de4801ab72 |
| test/baseline/g2-lockout.py | 3075 | 769 | 4e65e494c0c8b5f3876a31d51a68bda4d5b8aebee7f6ea58bc8d03dc7b70252a |
| test/baseline/rust/src/bin/g2.rs | 4794 | 1199 | 8efca3fe80a547d75fd22d843085fe35f5f861da1e0d14f68ca9ac882ccd3c11 |
| examples/skill/g3-frame.lang | 459 | 115 | 9110f6417bafb9fdfde7161f246ad3d5da2c76525945e47dd5c95795f27ac468 |
| test/baseline/g3-frame.py | 2377 | 595 | 5e817b3b90db9d12d29c8262c5025259339bb0633d7a669261e8a466f7e8b2c8 |
| test/baseline/rust/src/bin/g3.rs | 3230 | 808 | f5fcfb6641f323d37c0706b7521ec6389e125ed8002a5e53fbd57befaa4f0ea9 |
| examples/skill/g4-reserve.lang | 728 | 182 | f085fe1eb819792f6d361d7a2ff344f7c75cff70cd248d80c2e5b8f5f72d1f5a |
| test/baseline/g4-reserve.py | 3097 | 775 | 53328ffd466839612adcb08ad97fbf5ae3a17628bc8691ed914d808fb2f0664d |
| test/baseline/rust/src/bin/g4.rs | 3955 | 989 | 9012d0ed4c4b1a19322769d581561fcf0fa072372db53981d3b3b51ef07f1707 |
| examples/skill/g5-freshness.lang | 868 | 217 | 93c074ce511ad3a3405e5c0dbc08f4d7d480cf99b93e6426d44ca5977042a9c3 |
| test/baseline/g5-freshness.py | 8173 | 2044 | 4904669563e87bde812f4c2638ebe4488404d5e383d895993a28959060808586 |
| test/baseline/rust/src/bin/g5.rs | 10152 | 2538 | dadc10a370f82564464909bb385a60213dd6330782b2f897cd80bbdeb13ed6a7 |

estimate: ceil(bytes / 4) of each file; this is not a tokenizer count.

ratio of the estimates (test/baseline/g1-policy.py over examples/skill/g1-policy.lang): 3.41
ratio of the estimates (test/baseline/rust/src/bin/g1.rs over examples/skill/g1-policy.lang): 4.65
ratio of the estimates (test/baseline/g2-lockout.py over examples/skill/g2-lockout.lang): 3.59
ratio of the estimates (test/baseline/rust/src/bin/g2.rs over examples/skill/g2-lockout.lang): 5.60
ratio of the estimates (test/baseline/g3-frame.py over examples/skill/g3-frame.lang): 5.17
ratio of the estimates (test/baseline/rust/src/bin/g3.rs over examples/skill/g3-frame.lang): 7.03
ratio of the estimates (test/baseline/g4-reserve.py over examples/skill/g4-reserve.lang): 4.26
ratio of the estimates (test/baseline/rust/src/bin/g4.rs over examples/skill/g4-reserve.lang): 5.43
ratio of the estimates (test/baseline/g5-freshness.py over examples/skill/g5-freshness.lang): 9.42
ratio of the estimates (test/baseline/rust/src/bin/g5.rs over examples/skill/g5-freshness.lang): 11.70
ratio of the estimates (the 5 Python files over the 5 rampart-lang files): 5.27
ratio of the estimates (the 5 Rust files over the 5 rampart-lang files): 7.00
<!-- tokcount end -->

Result: for the 5 G together, the estimate of the Python files is 5.27
times the estimate of the rampart-lang files, and the estimate of the Rust
files is 7.00 times the estimate of the rampart-lang files.

## Notes

- Versions: `make check-baseline` records the `python3` version in
  `build/tokens/versions.txt`. The comparison of 2026-12-08 used
  `Python 3.15.2`, `rustc 1.96.0-nightly (cf7da0b72 2026-03-30)` and
  `cargo 1.96.0-nightly (e84cb639e 2026-03-21)`. The estimate itself uses
  no tool version; it reads only the bytes of the files.
- A `make tokens` run that replaces the estimate block must also remove
  the 2 estimate-compare lines in `Makefile` (`check:` after
  `build/tokcount --check`).
- Domain-library parity: G1 and G2 run in guest mode against the pinned
  `domain/domain.lang` (and G3 to G5 run with `--kit` against the same
  pinned domain library). The Python and Rust programs carry their own
  domain types and functions. In G2, rampart-lang proves 3 universal `Path`
  laws; Python and Rust check the `PenaltyHistory` laws exhaustively over
  both `PenaltyHistory` values and check the `ScoreParams`/`Score` reset
  law on concrete values (universal quantification over infinite types
  cannot be proved in Python or Rust without a prover).
- `#![allow(dead_code)]`: each Rust bin uses `#![allow(dead_code)]` for
  domain-parity fields and variants that the example does not read, so the
  S20 build finished with 0 warnings. The Python programs keep the
  same fields and variants.
