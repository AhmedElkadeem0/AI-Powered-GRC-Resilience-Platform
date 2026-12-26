#!/bin/sh
# Runs our tests and the copied team tests in parallel. Fails if any of them fails.
cd "$(dirname "$0")" || exit 1
export PYTHONDONTWRITEBYTECODE=1
logs=out/logs; mkdir -p $logs; py=$PWD/.venv/bin/python; pids=""
go() { name=$1; shift; "$@" > "$logs/$name.log" 2>&1 & pids="$pids $!:$name"; }
go base "$py" -W ignore -m unittest tests.test_base
go regulations "$py" -W ignore -m unittest tests.test_regulations
go second_reader "$py" -W ignore -m unittest tests.test_second_reader
go risks "$py" -W ignore -m unittest tests.test_risks
go treatment "$py" -W ignore -m unittest tests.test_treatment
go continuity "$py" -W ignore -m unittest tests.test_continuity
go policies "$py" -W ignore -m unittest tests.test_policies
go blue "$py" -W ignore -m unittest tests.test_blue
go safety "$py" -W ignore -m unittest tests.test_safety
go evidence "$py" -W ignore -m unittest tests.test_evidence
go local_ai "$py" -W ignore -m unittest tests.test_local_ai
for t in team/tests/test_*.py; do go "team_$(basename "$t" .py)" "$py" "$t"; done
go team_profiles "$py" team/handoff/check_profiles.py
go team_unchanged sha256sum --quiet -c team/SHA256SUMS
bad=0
for p in $pids; do if wait "${p%%:*}"; then echo "PASS ${p#*:}"; else echo "FAIL ${p#*:} (out/logs/${p#*:}.log)"; bad=1; fi; done
exit $bad
