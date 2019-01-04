.PHONY: all bootstrap doctor build test data demo bench stress docs acceptance verify release \
        assemble run native disassemble bootstrap-self fuzz diff debugger-demo clean

CARGO ?= cargo
PYTHON ?= python3
RUN_ID ?= local-$(shell date +%Y%m%d-%H%M%S)
PROFILE ?= dev
EVIDENCE ?= evidence/$(RUN_ID)
SILT_BIN ?= target/release/silt

all: build test

doctor:
	@bash scripts/doctor.sh

bootstrap: doctor
	@$(CARGO) build --workspace

build:
	@$(CARGO) build --workspace --release

test:
	@$(CARGO) test --workspace

data:
	@mkdir -p evidence/fixtures
	@echo "Data fixtures check complete"

assemble: build
	@$(SILT_BIN) assemble $(INPUT) -o $(OUTPUT)

run: build
	@$(SILT_BIN) run $(INPUT)

native: build
	@$(SILT_BIN) native $(INPUT) -o $(OUTPUT)

disassemble: build
	@$(SILT_BIN) disasm $(INPUT)

bootstrap-self: build
	@bash scripts/bootstrap_self.sh

fuzz: build
	@$(SILT_BIN) fuzz --iterations $${FUZZ_ITERS:-10000}

diff: build
	@$(SILT_BIN) diff --instructions $${DIFF_INSTS:-100000} --programs $${DIFF_PROGS:-10000}

debugger-demo: build
	@bash scripts/debugger_demo.sh

demo: build
	@bash scripts/run_demo.sh

bench: build
	@bash scripts/run_bench.sh

stress: build
	@bash scripts/run_stress.sh

docs:
	@bash scripts/check_docs.sh

acceptance: build
	@bash scripts/run_acceptance.sh "$(RUN_ID)" "$(PROFILE)"

verify: build
	@$(SILT_BIN) verify-bundle "$(EVIDENCE)"

release: build test docs
	@bash scripts/package_release.sh

clean:
	@$(CARGO) clean
	@rm -rf release/*.tar.gz
