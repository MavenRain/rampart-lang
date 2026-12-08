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
RAMPARTD_LIB = src/rampartd/wasm_interp.c src/rampartd/abi.c src/rampartd/replay.c src/rampartd/t2report.c $(JSONLIB)
RAMPARTD = src/rampartd/main.c $(RAMPARTD_LIB)
RAMPARTD_TOOL = test/rampartdtool.c $(RAMPARTD_LIB)
HEADERS = $(wildcard src/*.h src/front/*.h src/rampartd/*.h)

.PHONY: build check check-clang check-testnet clean

build: build/langc build/fronttool build/pathtool build/notraptool build/pintool build/rampartd build/rampartdtool build/mcptool build/skilltool build/x402stub build/servetool build/metatool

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

check: build/langc build/fronttool build/pathtool build/notraptool build/pintool build/rampartd build/rampartdtool build/mcptool build/skilltool build/x402stub build/servetool build/metatool check-clang
	sh test/gate.sh
	sh test/review.sh
	build/fronttool
	build/pathtool
	build/pintool
	build/rampartdtool
	build/mcptool --unit
	build/servetool --unit
	build/metatool --unit

# The public base-sepolia row (S19, Q-S19-1 (a)). It needs the network and
# 3 USER inputs (docs/SERVE.md). It is not a part of `make check`.
check-testnet: build/langc build/servetool
	build/servetool --testnet --count-log build/testnet-count.tsv

clean:
	rm -rf build
