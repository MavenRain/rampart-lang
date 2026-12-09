# Candidate milestones

These milestones are candidates only; the USER runs any campaign.

Each candidate below gives its scope, the open item that it closes, the
deliverable and the acceptance command. No candidate is funded or
scheduled. No candidate is a part of `make check` today. The open items
(`OI-36`, `OI-37`, `OI-38`) are in `docs/PLAN.md` section 15.

## M1: Live API token counts

- Scope and open item: closes `OI-38` (`docs/TOKEN-BASELINE.md`).
- Deliverable: run the live Anthropic `count_tokens` route on the 5 worked
  examples G1 to G5 (the `.lang`, Python and Rust files and the frame
  message). Replace the offline `ceil(bytes / 4)` estimate block of
  `docs/TOKEN-BASELINE.md` with dated totals and ratios that a model
  counted. Remove the 2 estimate-compare lines of the `check` target in
  `Makefile`.
- Acceptance command: `ANTHROPIC_API_KEY=... make tokens` (this needs the
  network), then `make check` (`token report hashes: 15 of 15`) and
  `make check-baseline` (`token outputs: 10 of 10`).

## M2: Panic-site `Outcome` branches and T2 `findings`

- Scope and open item: closes `OI-36`.
- Deliverable: add a minimum of one Rust panic-site `Outcome` branch to
  `domain/domain.lang` and `domain/t1.lang`, with a new ABI version in
  `docs/T1-ABI.md`. Make `src/rampartd/t2report.c` write structured
  entries in `"findings"`. Add a trace that gives a finding to
  `test/traces/` and its T2 golden file to `test/t2/`.
- Acceptance command: `make check`, then
  `build/rampartd replay --json build/demo/t1.wasm test/traces/<finding>.trace`
  gives a `"findings"` array that is not empty and that is equal to its
  golden file.

## M3: Dedicated A1 and E2 measure fields in T2

- Scope and open item: closes `OI-37`.
- Deliverable: add a dedicated A1 score-gain measure field and a dedicated
  E2 new-peer-budget measure field to `src/rampartd/t2report.h` and
  `src/rampartd/t2report.c`. Update the unit tests of
  `test/rampartdtool.c`, the `test/t2/*.json` golden files, `test/gate.sh`
  and `docs/DEMO.md`. After this change, A1 and E2 do not rely on indirect
  assertion counts.
- Acceptance command: `make check` (the `rampartd t2` rows and the
  `rampartd` tests pass), then `make demo` shows the new A1 and E2 fields
  in `measures`.

## M4: Pin bump with a span drift report

- Scope and open item: moves the pin to a newer telcoin-network commit.
  This uses `langc pins verify`, `langc pins bump` and
  `docs/R2-MINIMALITY.md`.
- Deliverable: move `pins/spans.tsv` from `6167184c0` to a newer
  telcoin-network commit that the USER selects, with `langc pins bump`.
  Write a checked span drift report. Update each domain definition and law
  whose span changed. Verify all rows of `docs/R2-MINIMALITY.md` again.
  Update `docs/PLAN.md` section 13.
- Acceptance command:
  `build/langc pins verify --tn "$RAMPART_TN"` gives 0 `CHANGED` rows
  after the bump, and `RAMPART_TN=/path/to/telcoin-network make check`
  passes its `pins` rows and its `r2 minimality` row.

## M5: Live x402 test-network run

- Scope and open item: opens the withdrawn slice S19b again
  (`Q-S19b-1 (a)`, `docs/SERVE.md`).
- Deliverable: do one live `base-sepolia` x402 v2 payment verification and
  settlement through a local TLS proxy, with a wallet and facilitator
  credentials that the USER supplies. Record the date, the rows and the
  sanitized counts in `docs/SERVE.md` and in `docs/PLAN.md` section 10. Do
  not record a secret.
- Acceptance command:
  `RAMPART_PAY_TO=... RAMPART_FACILITATOR_URL=... RAMPART_X402_PAYMENT=... make check-testnet`
  (this needs the network) exits 0, writes the count log
  `build/testnet-count.tsv`, and leaves 0 secrets in git.
