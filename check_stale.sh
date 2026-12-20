#!/usr/bin/env bash
set -u

STALE_AFTER=${STALE_AFTER:-300}
STALE_COUNT=0

printf '%-12s  %-24s  %8s  %s\n' CONTAINER IMAGE AGE STATUS
while read -r container image; do
  age=$(docker exec "$container" sh -c '
    stats=$(find /home/ubuntu/experiments -maxdepth 5 -name fuzzer_stats 2>/dev/null | head -1)
    [ -n "$stats" ] || exit 0
    echo $(( $(date +%s) - $(grep last_update "$stats" | cut -d: -f2) ))' 2>/dev/null)
  if [ -z "$age" ]; then
    status="NO STATS"
    STALE_COUNT=$((STALE_COUNT + 1))
  elif [ "$age" -ge "$STALE_AFTER" ]; then
    status="STALE"
    STALE_COUNT=$((STALE_COUNT + 1))
  else
    status="ok"
  fi
  printf '%-12s  %-24s  %7ss  %s\n' "$container" "$image" "${age:--}" "$status"
done < <(docker ps --filter label=pfb-campaign=1 --format '{{.ID}} {{.Image}}' | sort -k2)

echo "$STALE_COUNT of $(docker ps -q --filter label=pfb-campaign=1 | wc -l) containers stale (threshold ${STALE_AFTER} s)"
[ "$STALE_COUNT" -eq 0 ]
