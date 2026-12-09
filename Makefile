# Builds the rampart-lang kernel on the tcc-wasm host with TinyCC. S2 ports
# the kernel of pontoon-lang a82331d (from barter-lang a8f0f52).
# See README.md.
TCC ?= tcc
CC ?= cc
CFLAGS = -std=c99 -Wall -Werror -Isrc
CLANG_FLAGS = -std=c99 -Wall -Wextra -Wswitch-enum -Werror -fsyntax-only -Isrc
FRONT = src/front/base.c src/front/codes.c src/front/lexer.c src/front/parser.c src/front/front.c src/front/eval.c src/front/check.c src/front/fmt.c src/front/lower.c
PLANTAB = src/front/plantab.c
MCP = src/mcp.c
TARGET = src/wasm.c
PINS = src/pins.c src/sha256.c
REPORT = src/pinmap.c src/jsonin.c src/jcs.c src/jsonout.c src/report.c
LIA = src/lia.c
B64 = src/b64.c
X402 = src/x402.c
SERVE = src/serve.c
SRC = src/main.c $(FRONT) $(PLANTAB) $(MCP) $(TARGET) $(PINS) $(REPORT) $(LIA) $(B64) $(X402) $(SERVE)
FRONT_TOOL = test/fronttool.c $(filter-out src/front/front.c src/front/lower.c,$(FRONT))
PATH_TOOL = test/pathtool.c $(filter-out src/front/front.c src/front/lower.c src/front/fmt.c,$(FRONT))
NOTRAP_TOOL = test/notraptool.c
PIN_TOOL = test/pintool.c $(PINS)
JSONLIB = src/front/base.c src/jsonin.c src/jcs.c src/jsonout.c
MCP_TOOL = test/mcptool.c $(MCP) $(JSONLIB)
SKILL_TOOL = test/skilltool.c
X402_STUB = test/x402stub.c src/front/base.c src/jsonin.c src/sha256.c
SERVE_TOOL = test/servetool.c $(SERVE) $(MCP) $(B64) $(X402) $(JSONLIB) src/sha256.c
META_TOOL = test/metatool.c $(B64) $(X402) $(JSONLIB)
MIN_TOOL = test/mintool.c src/pinmap.c src/front/plantab.c src/front/base.c src/front/lexer.c src/front/parser.c
TOK_TOOL = test/tokcount.c src/sha256.c
RAMPARTD_LIB = src/rampartd/wasm_interp.c src/rampartd/abi.c src/rampartd/replay.c src/rampartd/t2report.c $(JSONLIB)
RAMPARTD = src/rampartd/main.c $(RAMPARTD_LIB)
RAMPARTD_TOOL = test/rampartdtool.c $(RAMPARTD_LIB)
HEADERS = $(wildcard src/*.h src/front/*.h src/rampartd/*.h)

.PHONY: build check check-clang check-baseline check-testnet tokens demo clean

build: build/langc build/fronttool build/pathtool build/notraptool build/pintool build/rampartd build/rampartdtool build/mcptool build/skilltool build/x402stub build/servetool build/metatool build/mintool build/tokcount

build/domain.c: domain/domain.lang gen/embed.c
	mkdir -p build
	$(TCC) -run gen/embed.c domain/domain.lang build/domain.c

build/langc: $(SRC) $(HEADERS) build/domain.c
	$(TCC) $(CFLAGS) -o build/langc $(SRC) build/domain.c

build/fronttool: $(FRONT_TOOL) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/fronttool $(FRONT_TOOL)

build/pathtool: $(PATH_TOOL) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/pathtool $(PATH_TOOL)

build/notraptool: $(NOTRAP_TOOL) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/notraptool $(NOTRAP_TOOL)

build/pintool: $(PIN_TOOL) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/pintool $(PIN_TOOL)

build/rampartd: $(RAMPARTD) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/rampartd $(RAMPARTD)

build/rampartdtool: $(RAMPARTD_TOOL) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/rampartdtool $(RAMPARTD_TOOL)

build/mcptool: $(MCP_TOOL) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/mcptool $(MCP_TOOL)

build/skilltool: $(SKILL_TOOL)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/skilltool $(SKILL_TOOL)

build/x402stub: $(X402_STUB) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/x402stub $(X402_STUB)

build/servetool: $(SERVE_TOOL) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/servetool $(SERVE_TOOL)

build/metatool: $(META_TOOL) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/metatool $(META_TOOL)

build/mintool: $(MIN_TOOL) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/mintool $(MIN_TOOL)

build/tokcount: $(TOK_TOOL) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/tokcount $(TOK_TOOL)

check-clang: build/domain.c
	$(CC) $(CLANG_FLAGS) $(SRC) build/domain.c
	$(CC) $(CLANG_FLAGS) $(FRONT_TOOL)
	$(CC) $(CLANG_FLAGS) $(PATH_TOOL)
	$(CC) $(CLANG_FLAGS) $(NOTRAP_TOOL)
	$(CC) $(CLANG_FLAGS) $(PIN_TOOL)
	$(CC) $(CLANG_FLAGS) $(RAMPARTD)
	$(CC) $(CLANG_FLAGS) $(RAMPARTD_TOOL)
	$(CC) $(CLANG_FLAGS) $(MCP_TOOL)
	$(CC) $(CLANG_FLAGS) $(SKILL_TOOL)
	$(CC) $(CLANG_FLAGS) $(X402_STUB)
	$(CC) $(CLANG_FLAGS) $(SERVE_TOOL)
	$(CC) $(CLANG_FLAGS) $(META_TOOL)
	$(CC) $(CLANG_FLAGS) $(TOK_TOOL)
	$(CC) $(CLANG_FLAGS) $(MIN_TOOL)

check: build/langc build/fronttool build/pathtool build/notraptool build/pintool build/rampartd build/rampartdtool build/mcptool build/skilltool build/x402stub build/servetool build/metatool build/mintool build/tokcount check-clang
	sh test/gate.sh
	sh test/review.sh
	build/fronttool
	build/pathtool
	build/pintool
	build/rampartdtool
	build/mcptool --unit
	build/servetool --unit
	build/metatool --unit
	build/mintool --unit
	build/tokcount --check docs/TOKEN-BASELINE.md
	build/tokcount --estimate > build/tokens-estimate.md
	awk '/^<!-- tokcount end -->/ {p = 0} p; /^<!-- tokcount begin -->/ {p = 1}' docs/TOKEN-BASELINE.md | cmp -s - build/tokens-estimate.md && echo "token estimate: passed" || { echo "FAIL tokens: the estimate block of docs/TOKEN-BASELINE.md is not the build/tokcount --estimate output"; exit 1; }

# The offline demo (S21, Q-S21-3 (a)): docs/DEMO.md. It needs no network and
# writes only below build/demo/. It is not a part of `make check`.
demo: build/langc build/rampartd
	mkdir -p build/demo
	build/langc --kit build domain/t1.lang -o build/demo/t1.wasm
	build/rampartd replay build/demo/t1.wasm test/traces/demo.trace
	build/rampartd replay --json build/demo/t1.wasm test/traces/demo.trace

# The public base-sepolia row (S19, Q-S19-1 (a)). It needs the network and
# 3 USER inputs (docs/SERVE.md). It is not a part of `make check`.
check-testnet: build/langc build/servetool
	build/servetool --testnet --count-log build/testnet-count.tsv

# S20 (Q-S0-36 (a), Q-S20-1 to Q-S20-6 (a)): equal-output check and API count
# route for docs/TOKEN-BASELINE.md. Neither target is part of `make check`
# (Q-S17-6 (a), Q-S20-5 (a)); `make check` runs the offline hash check and
# estimate compare. A `make tokens` run that replaces the estimate block must
# also remove the 2 estimate-compare lines in `check`.
TOKEN_API = https://api.anthropic.com/v1
TOKEN_VERSION ?= 2023-06-01
TOKEN_HEADERS = -H "x-api-key: $$ANTHROPIC_API_KEY" -H "anthropic-version: $(TOKEN_VERSION)"
TOKEN_PROGRAMS = g1-policy g2-lockout g3-frame g4-reserve g5-freshness
TOKEN_EVALS = g1-policy:validatorApplies g1-policy:bootstrapApplies g2-lockout:loadForgiven g2-lockout:protocolForgiven g3-frame:wireCap60 g3-frame:oversizedAllowed g3-frame:syncLimit g4-reserve:publicFreeAfterFlood g4-reserve:committeeGranted g5-freshness:staleVerdict g5-freshness:storeLenAfterStale
TOKEN_FILES = $(foreach g,$(TOKEN_PROGRAMS),examples/skill/$(g).lang test/baseline/$(g).py test/baseline/rust/src/bin/$(firstword $(subst -, ,$(g))).rs)
RUST_BUILD ?= cargo build -j 2

check-baseline: build/langc
	@command -v python3 >/dev/null 2>&1 || { echo "FAIL tokens: python3 is not found"; exit 1; }
	@command -v cargo >/dev/null 2>&1 || { echo "FAIL tokens: cargo is not found"; exit 1; }
	rm -rf build/tokens
	mkdir -p build/tokens
	{ date -u +%Y-%m-%dT%H:%M:%SZ; python3 --version; rustc --version; cargo --version; } > build/tokens/versions.txt
	cd test/baseline/rust && $(RUST_BUILD)
	for row in $(TOKEN_EVALS); do g=$${row%%:*}; kit=; case $$g in g3-frame|g4-reserve|g5-freshness) kit=--kit ;; esac; build/langc $$kit eval examples/skill/$$g.lang $${row#*:} >> build/tokens/$$g.want || exit 1; done
	for g in $(TOKEN_PROGRAMS); do python3 -I test/baseline/$$g.py > build/tokens/$$g.py.out && cmp -s build/tokens/$$g.want build/tokens/$$g.py.out || { echo "FAIL tokens: test/baseline/$$g.py failed or its output is not the langc eval output"; exit 1; }; test/baseline/rust/target/debug/$${g%%-*} > build/tokens/$$g.rs.out && cmp -s build/tokens/$$g.want build/tokens/$$g.rs.out || { echo "FAIL tokens: the Rust bin $${g%%-*} failed or its output is not the langc eval output"; exit 1; }; done
	@echo "token outputs: 10 of 10"

tokens: build/langc build/tokcount
	@test -n "$$ANTHROPIC_API_KEY" || { echo "FAIL tokens: ANTHROPIC_API_KEY is not set"; exit 1; }
	@command -v curl >/dev/null 2>&1 || { echo "FAIL tokens: curl is not found"; exit 1; }
	$(MAKE) check-baseline
	curl -sS --fail-with-body $(TOKEN_HEADERS) "$(TOKEN_API)/models?limit=1000" -o build/tokens/models.json
	build/tokcount --model build/tokens/models.json > build/tokens/model.txt
	model=$$(cut -d ' ' -f 1 build/tokens/model.txt); for f in frame $(TOKEN_FILES); do n=$${f##*/}; src=$$f; test $$f = frame && src=; build/tokcount --request "$$model" $$src > build/tokens/$$n.req.json || exit 1; curl -sS --fail-with-body $(TOKEN_HEADERS) -H "content-type: application/json" --data-binary @build/tokens/$$n.req.json "$(TOKEN_API)/messages/count_tokens" -o build/tokens/$$n.json || exit 1; done
	build/tokcount --table build/tokens > build/tokens/table.md
	cat build/tokens/model.txt build/tokens/versions.txt build/tokens/table.md

clean:
	rm -rf build
