#!/usr/bin/env bash
# Runs the suite in three independent parts, each with its own servers and database.
cd "$(dirname "$0")" || exit 1
mkdir -p test-results
i=0; pids=()
for part in "attack, containment|editing|missions explain|autopilot" "forced failure|network filters|outside agent|model mission" "evidence search|guided|layout|entry"; do
  model=; [ $i = 1 ] && model=1  # only this part has a stand-in model
  E2E_MODEL=$model E2E_SLOT=$i npx playwright test -g "$part" > "test-results/part-$i.log" 2>&1 & pids+=($!); i=$((i+1))
done
status=0; for p in "${pids[@]}"; do wait "$p" || status=1; done
grep -hE "^ +(ok|x|✓|✘) |passed|failed|Error:" test-results/part-*.log
exit $status
