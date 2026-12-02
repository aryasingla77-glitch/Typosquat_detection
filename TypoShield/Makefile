CXX      := g++
CXXFLAGS := -std=c++14 -O2 -Wall -Wextra -Wpedantic -Iinclude
BUILD    := build

ifeq ($(OS),Windows_NT)
EXE      := .exe
RUN_PATH = $(subst /,\,$(1))
MKDIR    := if not exist $(BUILD) mkdir $(BUILD)
RM       := if exist $(BUILD) rmdir /s /q $(BUILD)
else
EXE      :=
RUN_PATH = $(1)
MKDIR    := mkdir -p $(BUILD)
RM       := rm -rf $(BUILD)
endif

TESTS     := test_levenshtein test_bktree test_trie test_bloom test_engine
TEST_BINS := $(patsubst %,$(BUILD)/%$(EXE),$(TESTS))
CLI_BIN   := $(BUILD)/typoshield$(EXE)
BENCH_BIN := $(BUILD)/simulation$(EXE)

.PHONY: all test bench clean

all: $(CLI_BIN) $(BENCH_BIN) $(TEST_BINS)

$(BUILD):
	$(MKDIR)

$(CLI_BIN): src/main.cpp include/typoshield/*.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) src/main.cpp -o $@

$(BENCH_BIN): bench/simulation.cpp include/typoshield/*.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) bench/simulation.cpp -o $@

$(BUILD)/test_%$(EXE): tests/test_%.cpp tests/test_runner.hpp include/typoshield/*.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -Itests $< -o $@

test: $(TEST_BINS)
	@$(foreach bin,$(TEST_BINS),$(call RUN_PATH,$(bin)) &&) echo All test suites passed.

bench: $(BENCH_BIN)
	$(call RUN_PATH,$(BENCH_BIN))

clean:
	$(RM)
