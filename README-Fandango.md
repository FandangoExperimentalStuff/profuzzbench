# Fandango: Specification-Based Fuzzing of Stateful Network Protocols

Fandango generates protocol sessions from a `.fan` specification of the protocol. The fandango driver (`../fandango-driver`) lets Fandango talk to a server under test as one party of the specification. It runs the server under AFL's fork server, reads AFL's coverage map, and writes its results in the AFLNet layout (`replayable-queue`, `fuzzer_stats`, ...), so the results are analyzed like those of the other fuzzers.

# Running Fandango with ProFuzzBench

Every target includes a `Dockerfile-fandango` that builds on top of the default Dockerfile for the target. It installs Fandango and the driver with the versions locked in `uv.lock` of the workspace, and replaces the run script of the image with `fandango-run.sh`. The server under test is the AFL-instrumented build of the default image, and coverage is measured as for AFLNet and StateAFL: `measure-queue-coverage` replays the `replayable-queue` with the driver against the gcov build of the default image, configured by `coverage-replay.env` of the target.

To build a target for Fandango:
```bash
cd $PFBENCH
cd subjects/FTP/LightFTP
docker build . -t lightftp
docker build . -f Dockerfile-fandango -t lightftp-fandango --build-context fandango-workspace=$PFBENCH/..
```

The script [profuzzbench_build_all.sh](scripts/execution/profuzzbench_build_all.sh) builds the Fandango images of all targets that support Fandango.

The Fandango specification of a target is stored with the target, like its seeds, in `subjects/<protocol>/<target>/fan-specs/` (e.g., `subjects/FTP/LightFTP/fan-specs/ftp-adapted.fan`). `Dockerfile-fandango` copies it into the image at `/home/ubuntu/experiments/fan-specs/`, and sets the values the specification reads from the environment for this server (e.g., the FTP credentials). `OPTS[<target>,fandango]` in [jobs.conf](jobs.conf) passes it to the driver with `--spec`.

To run a campaign (`./launch.sh --help` lists its settings), first print the waves it would start, then start it inside tmux:
```bash
cd $PFBENCH
FUZZERS=fandango TARGETS="lightftp proftpd" RUNS=1 RESULTS=$PWD/results/test ./launch.sh --plan
FUZZERS=fandango TARGETS="lightftp proftpd" RUNS=1 RESULTS=$PWD/results/test ./launch.sh
```

To run a single fuzzing run:
```bash
cd $PFBENCH
./run_one.sh lightftp fandango 1
```

Every target has a `fan-specs/` directory and an entry `OPTS[<target>,fandango]` in [jobs.conf](jobs.conf), which names the specification the target runs with (`<protocol>-adapted.fan`, e.g., `dns-adapted.fan` for Dnsmasq). Next to it, `<protocol>.fan` is the specification as the mining pipeline produced it; `fan-specs/README.md` lists how the two differ. To run Fandango on a target with another specification, put it into the target's `fan-specs/` directory, name it in `OPTS[<target>,fandango]`, and rebuild the target's Fandango image. The run is limited to the fuzzing time with `timeout`, as for AFLNet and StateAFL. A server that does not answer a message within `TEST_TIMEOUT` counts as hanging (`--response-timeout`).

These scripts evaluate the results of campaigns and the specifications:
- [remeasure_campaign.py](scripts/analysis/coverage/remeasure_campaign.py) `INPUT OUTPUT` measures the coverage of every result archive of a campaign again with `measure-queue-coverage`, in the image of its fuzzer, and writes the archives with the new coverage files to `OUTPUT`. `--cores` and `--sibling-offset` must match the CPUs of the machine (one replay per core, never core 0).
- [coverage_table.py](scripts/analysis/coverage_table.py) `RESULTS_DIR [--latex]` prints the coverage per target and fuzzer, the time Fandango needed to reach the best baseline, and Fandango's coverage with seeds.
- [adaptation_table.py](scripts/analysis/adaptation_table.py) `[--latex]` prints the size of each grammar, the lines its adaptation changed, and its corrections and tolerances.
- [generation_table.py](scripts/analysis/generation_table.py) `[--mined]` counts, from the `.fan` files only, the share of Python lines and which rules of the client messages the grammar expands and which Python sets. It needs Fandango: `uv run python scripts/analysis/generation_table.py`.
- [runs_table.py](scripts/analysis/runs_table.py) `RESULTS_DIR` prints the number of runs per target and fuzzer and lists the runs that fuzzed for less than 24 h.
- [crashes.py](scripts/analysis/findings/crashes.py) and [fault_table.py](scripts/analysis/findings/fault_table.py) replay the crashes of a campaign and print the faults per target and fuzzer, see the [README](scripts/analysis/findings/README.md).

Please see the main [README.md](README.md) for more information about how to analyze experiments with ProFuzzBench.
