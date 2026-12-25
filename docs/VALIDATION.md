# rampart-lang validation

Date: 2026-12-09. Scope: slices S0 to S22 of `docs/PLAN.md` section 14
(slice S19b is withdrawn; slice S22 close is DONE). Toolchains:
TinyCC `0.9.28rc` (`mob@0fb54300`, AArch64 Darwin) and Apple clang
`21.0.0` (`clang-2100.0.123.102`). `llms.txt` does not link this file:
`test/metatool.c` keeps `docs/VALIDATION.md` in `LLMS_DRAFTS`.

## Offline gate (`make check`)

Full serial `make check` runs offline with 0 network requests
(`RAMPART_TN`, `RAMPART_PAY_TO`, `RAMPART_FACILITATOR_URL`,
`RAMPART_X402_PAYMENT`, and `ANTHROPIC_API_KEY` unset, so span pinning
reports `pins: SKIPPED (no RAMPART_TN)`).

- Builds: 14 TinyCC binaries (`make build`).
- Static check (`make check-clang`): 14 of 14 targets compiled with
  `-std=c99 -Wall -Wextra -Wswitch-enum -Werror -fsyntax-only` and 0
  warnings (S21 adds `test/mintool.c` as the 14th target).
- Result lines: 73 total (62 rows in `test/gate.sh` + 11 post-gate tool
  lines, excluding Make recipe echo lines), +2 over the S20 baseline of
  71 lines (0 regressions on all 71 S20 lines).
- New S21 rows (2):
  1. `test/gate.sh` row: `r2 minimality: 53 of 54 (1 waived: OI-39)`
     (`build/mintool --check docs/R2-MINIMALITY.md`).
  2. Post-gate row: `r2 minimality unit: 7 passed`
     (`build/mintool --unit`).
- Post-gate tool lines (11):
  1. `sh test/review.sh`: `review regressions: passed`
  2. `build/fronttool`: `domain regressions: passed`
  3. `build/pathtool`: `path regressions: passed`
  4. `build/pintool`: `pin tests: 32 passed`
  5. `build/rampartdtool`: `rampartd tests: 297 passed`
  6. `build/mcptool --unit`: `mcp unit: 3 passed`
  7. `build/servetool --unit`: `serve unit: 6 passed`
  8. `build/metatool --unit`: `meta unit: 6 passed`
  9. `build/mintool --unit`: `r2 minimality unit: 7 passed`
  10. `build/tokcount --check docs/TOKEN-BASELINE.md`:
      `token report hashes: 15 of 15`
  11. Estimate compare (`build/tokcount --estimate` against
      `docs/TOKEN-BASELINE.md`): `token estimate: passed`
- S21 measurement: exit 0, `gate: 0 failures`, 0 lingering processes in
  the repository, wall time `677.33 s` real, peak RSS `2658 MiB`
  (`2.60 GiB`, `2787426304` bytes <= 4 GiB). Logs: `W/s21/check.log`
  (`63d824c3`, 103 lines), `W/s21/u5-time.log` (`42a4492c`),
  `W/s21/u5-check.summary` (`9bbb1770`).
- S20 baseline comparison: `911.26 s` real, peak RSS `2145 MiB`
  (`2.10 GiB`, `2250063872` bytes), 71 result lines
  (`W/s20/check.log` `70a1eaff`).

## S21 mutation suite

The S21 8-mutant suite (`W/s21/u5-mutants.sh`, log
`W/s21/u5-mutants.log` `e99e3a18`) runs on temporary copies and
symlinked shadow directories outside the repository (digest unchanged
before and after: `c6b16409`). Result: `8 of 8 KILLED`, with `3 of 3`
controls OK (`C0`, `C7`, `C8`).

- `M1` (rule (i)): row 1 span outside the three paths ->
  `build/mintool --check` exits 1 (KILLED).
- `M2` (rule (ii)): row 1 span unequal to `pins/spans.tsv` ->
  `build/mintool --check` exits 1 (KILLED).
- `M3` (rule (iii)): row 2 witness definition missing ->
  `build/mintool --check` exits 1 (KILLED).
- `M4` (rule (iii)): row 2 symbol not reached from witness ->
  `build/mintool --check` exits 1 (KILLED).
- `M5` (rule (iii)): row 1 witness outside the corpus ->
  `build/mintool --check` exits 1 (KILLED).
- `M6` (rule (iv)): `build/mintool --negative bad-own-step` exits 1 with
  empty stdout and `FAIL:` on stderr (KILLED).
- `M7` (`llms.txt` draft guard): shadow directory adding a `SPEC.md`
  link -> `build/metatool --check` exits 1 (KILLED).
- `M8` (`README.md` stale number): shadow directory changing `5.27` to
  `9.99` -> `sh test/review.sh` exits 1 (KILLED).

## S22 close verification

S22 is a records-only close (Q-S22-0 (a)). It changes `docs/PLAN.md`,
`docs/STATUS.md`, `docs/VALIDATION.md`, `README.md`, and `AGENTS.md`
only, with 0 edits to code, `Makefile`, `test/*`, `llms.txt`, and the
122 frozen files. Thus the S21 gate and the S21 mutation suite above
carry to S22 (Q-S22-1 (a)): S22 runs no full `make check`, no mutants,
and no builds. The offline close verifier `W/s22/u3-verify.sh` runs on
the final S22 tree with 0 network requests:

1. `sh test/review.sh`: `review regressions: passed`.
2. `build/metatool --check`: `meta server: 1 of 1`,
   `meta openapi: 9 of 9`, `meta llms: 1 of 1`, `meta funding: 1 of 1`.
3. `build/mintool --check docs/R2-MINIMALITY.md`:
   `r2 minimality: 53 of 54 (1 waived: OI-39)`.
4. `build/tokcount --check docs/TOKEN-BASELINE.md`:
   `token report hashes: 15 of 15`.
5. ASCII audit: the 5 changed files are pure ASCII, with 0 em dashes
   and 0 en dashes.
6. Kept-hash audit: `git diff --name-only eb0166e` lists the 5 changed
   files only, and 634 of 634 other tracked files keep their `eb0166e`
   hashes (`W/s22/u2-kept.sha`; this set includes the 122 frozen files).
7. The `build/` tools that the checks use are newer than their sources,
   and 0 processes are left in the repository.

## Non-gate offline targets

- `make demo`: offline demo replay (`docs/DEMO.md`). Passes in S21 U4
  verification (`W/s21/u4-verify.sh` check 3): text replay is byte-equal
  to `test/traces/expect.txt` line 1 field 3, T2 JSON replay is
  byte-equal to `test/t2/demo.json` line 1, stderr is empty (42 steps,
  43 calls, 62 assertions, 0 overflows).
- `make check-baseline`: offline (`CARGO_NET_OFFLINE=true`), recorded in
  S20 with `token outputs: 10 of 10`, exit 0, `2.74 s` real, peak RSS
  `52 MiB` (`54558720` bytes <= 4 GiB), log `W/s20/check-baseline.log`
  (`219764c5`). The Python and Rust baselines are unchanged in S21.
  That run is from 2026-12-08, when the target also compiled the Rust
  files. Now the target runs only the Python programs and prints
  `token outputs: 5 of 5`.

## Network and USER-key targets

These targets are excluded from `make check` and are not run in S21 or S22:

- `make check-testnet`: public test-network row on `base-sepolia`
  (`docs/SERVE.md`, fail-closed without USER-signed input). No live run
  is recorded or planned (slice S19b withdrawn, Q-S19b-1 (a)).
- `make tokens`: live tokenizer API count (`docs/TOKEN-BASELINE.md`,
  fail-closed with exit code 2 when `ANTHROPIC_API_KEY` is unset). Not
  run because no API key is available (OI-38).
