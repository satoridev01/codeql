#!/bin/bash
# Where the last hour of attack requests stopped, written to analyze-losses.txt: the repositories
# with most 401/403 and why their sign-in failed, and what unrepaired 400/422 answers said.
D=$HOME/rustspector-online
cd "$D" || exit 1
{
  date -u +%FT%TZ
  echo "== 401/403 by repository (count | sign-in plan | reason | token presented)"
  for f in $(find state/runs targets/*/state/runs -name "*.verify.log" -mmin -${1:-70} 2>/dev/null); do
    n=$(grep -c -- "-> HTTP 401\|-> HTTP 403" "$f"); [ "$n" -gt 15 ] || continue
    s=$(grep -m1 -o "sign-in for routes behind authentication: .*" "$f" | cut -c40-100)
    r=$(grep -m1 -o "opened no session.*" "$f" | cut -c1-200)
    t=$(grep -m1 -o "presenting the [a-z ]*token[^ ]*\( the program wrote to [^ ]*\)\?" "$f")
    echo "$n $(basename "$f" .verify.log | cut -c1-28) | ${s:-NO-PLAN} | $r | $t"
  done | sort -rn | head -12
  echo "== unrepaired 4xx answers"
  grep -h "with nothing to repair" $(find state/runs targets/*/state/runs -name "*.verify.log" -mmin -${1:-70} 2>/dev/null) 2>/dev/null | sed "s/\[verify\] //" | cut -c1-170 | sort | uniq -c | sort -rn | head -12
} > "$D/analyze-losses.txt.new" 2>&1 && mv "$D/analyze-losses.txt.new" "$D/analyze-losses.txt"
