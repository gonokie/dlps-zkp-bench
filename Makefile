.PHONY: test bench audit analyze plots all

test:
	go test -v ./...

bench:
	go run ./cmd/dlps-runner

audit:
	go run ./cmd/zk-auditor

analyze:
	python3 analysis/analyze_live_traces.py

plots:
	python3 analysis/plot_dlps.py

all: test bench audit analyze plots
