# Fault table

`crashes.py` replays the crashes saved in a campaign, `fault_table.py` prints the LaTeX table of the faults per target and fuzzer:

```bash
cd $PFBENCH
python3 scripts/analysis/findings/crashes.py results/campaign-1-remeasured results/faults
python3 scripts/analysis/findings/fault_table.py results/faults
```

`crashes.py` runs `replay.py` in the Docker images of the campaign, so these have to be built first. It writes `crashes.csv` with the crashes that AddressSanitizer reports in the replay, and keeps the reports in `reports/`. Crashes that already have a report are not replayed again. To replay all of them, delete `reports/`.

Two more files in `results/faults` are maintained by hand:
- `violations.csv` (`target,violation,requirement,archive,session,report`) lists the violations of the specification that were found in the runs and checked manually.
- `test-setup.csv` (`target,crash,reason`) lists crashes that are caused by the test setup and are left out of the table. `crash` has to match the entry in `crashes.csv`.

In the table, `C` stands for a crash, `S` for a violation of the specification, `--` for no fault, and `n/a` for a fuzzer without runs on the target.
