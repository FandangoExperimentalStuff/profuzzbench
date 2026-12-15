#!/bin/bash
# Usage: measure-queue-coverage <queue-dir> <coverage-csv> <sessions-per-sample> [with-seeds]
# Replays every framed session file of <queue-dir> once, in the order the fuzzer saved them, against the gcov build
# described by coverage-replay.env (from its client port LOCAL_PORT, if set) and writes the coverage over time to <coverage-csv>, in the cov_over_time.csv format of ProFuzzBench,
# and the line coverage per file after the last session next to it, as gcovr JSON (<coverage-csv> with _lines.json for .csv)
# and as HTML report (<coverage-csv> with _html/index.html for .csv), which leaves out the files whose source is missing.
# Where <queue-dir>-trees/ holds the session trees (Fandango's queues), the replay plays each session's tree, as Fandango
# played it, through the party classes of the spec SIDE_PARTY_SPEC
# (default: the .fan file in $WORKDIR/fan-specs) and its settings in the .env files next to it, run by the Python of
# Fandango's image (SIDE_PARTY_PYTHON, default /home/ubuntu/fandango/bin/python).
# with-seeds: replays the seed files of SEED_DIR first, stamped with the start time in the fuzzer_stats next to <queue-dir>.
set -eu

QUEUE=$1
COVERAGE_CSV=$2
LINE_COVERAGE_JSON=${COVERAGE_CSV%.csv}_lines.json
LINE_COVERAGE_HTML=${COVERAGE_CSV%.csv}_html
SESSIONS_PER_SAMPLE=$3
SEED_MODE=${4:-}
COVERAGE_REPLAY_ENV=${COVERAGE_REPLAY_ENV:-$WORKDIR/coverage-replay.env}
DRIVER_PYTHON=${DRIVER_PYTHON:-/home/ubuntu/driver/bin/python}
SUT_LD_PRELOAD=${LD_PRELOAD:-}
unset LD_PRELOAD

source "$COVERAGE_REPLAY_ENV"
GCOV_ROOT=$(eval echo "$GCOV_ROOT")
if [ "$SEED_MODE" = "with-seeds" ]; then
  SEEDED=$(mktemp -d)/replayable-queue
  mkdir -p "$SEEDED"
  cp "$WORKDIR/$SEED_DIR"/*.raw "$SEEDED/"
  touch -d "@$(sed -n 's/^start_time *: *//p' "$(dirname "$QUEUE")/fuzzer_stats")" "$SEEDED"/*.raw
  cp -p "$QUEUE"/id* "$SEEDED/" 2>/dev/null || true
  if [ -d "${QUEUE%/}-trees" ]; then
    cp -pr "${QUEUE%/}-trees" "$SEEDED-trees"
  fi
  QUEUE=$SEEDED
elif [ -n "$SEED_MODE" ]; then
  echo "unknown seed mode: $SEED_MODE" >&2
  exit 1
fi
DRIVER_OUT=$(mktemp -d)/replay-out

cd "$WORKDIR/$GCOV_DIR"
if [ -n "$SETUP" ]; then
  ( set +e; eval "$SETUP" ) || true
fi
DRIVER_OPTIONS=(--out "$DRIVER_OUT" --endpoint "$ENDPOINT" --corpus "$QUEUE" --executor plain
  --gcov-root "$GCOV_ROOT" --gcov-every "$SESSIONS_PER_SAMPLE" -W "$FIRST_RESPONSE_MS" -w "$FOLLOW_UP_US"
  -K --kill-signal "$KILL_SIGNAL" --exit-grace-ms "$EXIT_GRACE_MS" -D "$INIT_WAIT_US")
if [ -n "$CLEANUP" ]; then
  DRIVER_OPTIONS+=(-c "$CLEANUP")
fi
if [ -n "${LOCAL_PORT:-}" ]; then
  DRIVER_OPTIONS+=(--local-port "$LOCAL_PORT")
fi
if [ -n "$GCOV_COLLECT" ]; then
  DRIVER_OPTIONS+=(--gcov-collect "$GCOV_COLLECT")
fi
if [ -d "${QUEUE%/}-trees" ]; then
  SIDE_PARTY_SPEC=${SIDE_PARTY_SPEC:-$(ls "$WORKDIR"/fan-specs/*.fan | head -1)}
  for SPEC_ENV in "$(dirname "$SIDE_PARTY_SPEC")"/*.env; do
    if [ -e "$SPEC_ENV" ]; then set -a; source "$SPEC_ENV"; set +a; fi
  done
  DRIVER_OPTIONS+=(--spec "$SIDE_PARTY_SPEC")
  DRIVER_PYTHON=${SIDE_PARTY_PYTHON:-/home/ubuntu/fandango/bin/python}
fi
SUT_COMMAND=(sh -c "exec $SUT")
if [ -n "$SUT_LD_PRELOAD" ]; then
  SUT_COMMAND=(env "LD_PRELOAD=$SUT_LD_PRELOAD" "${SUT_COMMAND[@]}")
fi
"$DRIVER_PYTHON" -m fandango_driver replay "${DRIVER_OPTIONS[@]}" -- "${SUT_COMMAND[@]}"
cp "$DRIVER_OUT/cov_over_time.csv" "$COVERAGE_CSV"
gcovr -r "$GCOV_ROOT" --json -o "$LINE_COVERAGE_JSON"
MISSING_SOURCE_FILTERS=()
while IFS= read -r MISSING_SOURCE; do
  MISSING_SOURCE_FILTERS+=(-e "$MISSING_SOURCE")
done < <(python3 -c '
import json, os, re, sys
for entry in json.load(open(sys.argv[1]))["files"]:
    source = os.path.join(sys.argv[2], entry["file"])
    if not os.path.exists(source):
        print(re.escape(os.path.abspath(source)))
' "$LINE_COVERAGE_JSON" "$GCOV_ROOT")
mkdir -p "$LINE_COVERAGE_HTML"
gcovr -r "$GCOV_ROOT" "${MISSING_SOURCE_FILTERS[@]}" --html --html-details -o "$LINE_COVERAGE_HTML/index.html"
