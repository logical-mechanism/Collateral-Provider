#!/usr/bin/env bash
# Production acceptance test for the address the service sees
# (docs/DEPLOY.md, "Which address the service sees"). Run it from a machine in
# a permitted place after every change to CLIENT_IP_HEADER, TRUSTED_PROXY_IPS
# or the platform in front.
#
#   scripts/bash/check-client-ip.sh [base-url] [default-hostname-url]
#
# base-url defaults to https://www.giveme.my. default-hostname-url is the
# app's own https://<app>.ondigitalocean.app address; with it, the checks are
# repeated there. It needs curl and jq. The probe checks send the URL to
# check-host.net, a third party, which requests it from its own machines.
#
# THROTTLE_TEST=1 also spends this machine's whole collateral budget
# (COLLATERAL_THROTTLE_RATE, default 360/min; set THROTTLE_RATE to match) and
# expects a 429. That is one minute of refusals for this address only.
#
# It never fails silently: every check prints PASS, FAIL or NOTE, and the
# exit status is the number of failures (capped at 100).
set -u

BASE=${1:-https://www.giveme.my}
SECOND=${2:-}
RESTRICTED=5.22.0.1   # IR in the bundled list
PERMITTED=8.8.8.8
pass=0
fail=0

ok() { echo "PASS  $*"; pass=$((pass + 1)); }
bad() { echo "FAIL  $*"; fail=$((fail + 1)); }
note() { echo "NOTE  $*"; }
code() { curl -s -o /dev/null --max-time 15 -w '%{http_code}' "$@"; }

# Each check-host.net node in country $1 requests URL $2. Prints one
# "<node> <status>" line per node; the status is "none" when the node got no
# HTTP answer (a timeout, or a reset by a national filter).
probe() {
  local accept='Accept: application/json' nodes query url id result
  nodes=$(curl -s --max-time 20 -H "$accept" https://check-host.net/nodes/hosts) || return 1
  query=$(jq -r --arg cc "$1" \
    '[.nodes | to_entries[] | select(.value.location[0] == $cc) | "node=" + .key] | join("&")' \
    <<<"$nodes")
  [ -n "$query" ] || return 1
  url=$(jq -rn --arg u "$2" '$u | @uri')
  id=$(curl -s --max-time 20 -H "$accept" "https://check-host.net/check-http?host=$url&$query" |
    jq -r '.request_id // empty')
  [ -n "$id" ] || return 1
  for _ in $(seq 1 24); do
    sleep 5
    result=$(curl -s --max-time 20 -H "$accept" "https://check-host.net/check-result/$id")
    [ "$(jq '[.[] | select(. == null)] | length' <<<"$result")" = 0 ] && break
  done
  jq -r 'to_entries[] | "\(.key) " + (if .value == null then "none" else (.value[0][3] // "none" | tostring) end)' \
    <<<"$result"
}

# Probes from country $1 at URL $2 must all answer $3 ($4 names the check).
# Nodes with no answer are noted, not counted; at least one must answer.
probe_check() {
  local lines answered wrong
  lines=$(probe "$1" "$2") || { bad "$4: check-host.net gave no result"; return; }
  echo "$lines" | sed 's/^/      /'
  answered=$(grep -vc ' none$' <<<"$lines")
  wrong=$(grep -v ' none$' <<<"$lines" | grep -vc " $3\$")
  if [ "$answered" = 0 ]; then
    bad "$4: no probe got an answer"
  elif [ "$wrong" != 0 ]; then
    bad "$4: $wrong of $answered answers were not $3"
  else
    ok "$4: $answered answers, all $3"
  fi
  [ "$answered" -lt "$(wc -l <<<"$lines")" ] && note "$4: some probes got no answer (filtering or timeouts)"
}

# A forged header from this (permitted) machine must never produce a 451.
# 200 means it was replaced or ignored; 503 means it reached the service and
# was refused as unidentifiable, which is safe but means the platform passed
# it through.
forged_check() {
  local url=$1 label=$2 status
  shift 2
  status=$(code "$url" "$@")
  case "$status" in
    200) ok "$label: 200" ;;
    503) ok "$label: 503, passed through by the platform and refused by the service" ;;
    451) bad "$label: 451, a caller can choose its address" ;;
    *) bad "$label: unexpected $status" ;;
  esac
}

origin_checks() {
  local base=$1 label=$2
  echo "== $label: forged headers from this machine"
  local baseline
  baseline=$(code "$base/known_hosts/")
  if [ "$baseline" = 200 ]; then
    ok "$label: an ordinary request from here is served"
  else
    bad "$label: an ordinary request from here got $baseline (is this machine in a permitted place?)"
  fi
  for value in "$RESTRICTED" "$PERMITTED"; do
    for name in X-Forwarded-For do-connecting-ip X-Real-IP True-Client-IP; do
      forged_check "$base/known_hosts/" "$label: $name: $value" -H "$name: $value"
    done
    forged_check "$base/known_hosts/" "$label: Forwarded: for=$value" -H "Forwarded: for=$value"
  done
  forged_check "$base/known_hosts/" "$label: do-connecting-ip twice" \
    -H "do-connecting-ip: $PERMITTED" -H "do-connecting-ip: $RESTRICTED"
  forged_check "$base/known_hosts/" "$label: malformed do-connecting-ip" -H "do-connecting-ip: not-an-ip"
  note "$label: CF-Connecting-IP from a client is $(code "$base/known_hosts/" -H "CF-Connecting-IP: $RESTRICTED") (Cloudflare refuses it with its error 1000)"
  local collateral
  collateral=$(code -X POST "$base/preprod/collateral/" -H 'Content-Type: application/json' \
    -H "X-Forwarded-For: $RESTRICTED" -H "do-connecting-ip: $RESTRICTED" --data '{"tx":"zz"}')
  case "$collateral" in
    400 | 429 | 503) ok "$label: a forged POST to the collateral endpoint is not refused as sanctioned ($collateral)" ;;
    *) bad "$label: a forged POST to the collateral endpoint got $collateral" ;;
  esac

  echo "== $label: real callers"
  # Three rounds from every Iranian node: at least two dozen requests, so
  # both gunicorn workers are all but certain to have answered some.
  for round in 1 2 3; do
    probe_check ir "$base/known_hosts/" 451 "$label: callers in Iran, round $round"
  done
  probe_check de "$base/known_hosts/" 200 "$label: callers in Germany"
  probe_check us "$base/known_hosts/" 200 "$label: callers in the US"
}

origin_checks "$BASE" "$BASE"
[ -n "$SECOND" ] && origin_checks "$SECOND" "$SECOND"

echo "== IPv6"
if curl -6 -s -o /dev/null --max-time 10 "$BASE/livez"; then
  status=$(code -6 "$BASE/known_hosts/")
  [ "$status" = 200 ] && ok "an ordinary IPv6 caller is served" || bad "an ordinary IPv6 caller got $status"
else
  note "this machine has no IPv6 route; run again from one that does"
fi
note "a sanctioned IPv6 caller can't be produced from here; the unit tests cover it"

echo "== Shared caches"
for path in / /known_hosts/ /api/schema/ /static/favicon.ico; do
  first=$(curl -s -o /dev/null -D - --max-time 15 "$BASE$path" | tr -d '\r')
  second=$(curl -s -o /dev/null -D - --max-time 15 "$BASE$path" | tr -d '\r')
  id1=$(grep -i '^x-request-id:' <<<"$first" | awk '{print $2}')
  id2=$(grep -i '^x-request-id:' <<<"$second" | awk '{print $2}')
  cache=$(grep -i '^cf-cache-status:' <<<"$second" | awk '{print $2}')
  control=$(grep -i '^cache-control:' <<<"$second" | cut -d' ' -f2-)
  if [ -n "$id1" ] && [ "$id1" != "$id2" ] && [ "$cache" != HIT ] &&
    grep -qiE 'private|no-store' <<<"$control" && ! grep -qi public <<<"$control"; then
    ok "$path reaches the service every time (cache-control: $control, cf-cache-status: ${cache:-none})"
  else
    bad "$path: request ids $id1/$id2, cf-cache-status ${cache:-none}, cache-control ${control:-none}"
  fi
done

if [ "${THROTTLE_TEST:-0}" = 1 ]; then
  echo "== Per-client throttle"
  rate=${THROTTLE_RATE:-360}
  sent=$((rate + 20))
  # Eight at a time. One by one, this many requests take longer than the
  # throttle's one-minute window, so the oldest expire before it trips.
  codes=$(seq 1 "$sent" | xargs -P 8 -I{} curl -s -o /dev/null --max-time 15 -w '%{http_code}\n' \
    -X POST "$BASE/preprod/collateral/" -H 'Content-Type: application/json' --data '{"tx":"zz"}')
  limited=$(grep -c '^429$' <<<"$codes")
  if [ "$limited" -gt 0 ]; then
    ok "this machine's own budget runs out: $limited of $sent requests got 429"
    note "now, within the minute, POST from another network (e.g. a phone hotspot): it must get 400, not 429"
  else
    bad "no 429 in $sent requests sent eight at a time: $(sort <<<"$codes" | uniq -c | tr -s ' \n' ' ')"
  fi
fi

echo
echo "passed $pass, failed $fail"
exit $((fail > 100 ? 100 : fail))
