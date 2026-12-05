#!/bin/sh
# MKZO Scenario A/B: rate-ladder load test (increasing call rate, with/without
# Fail2Ban), matching the plan's "-r 1,3,5,10,20..." requirement (items 49-51)
# for a before/after comparison graph/table.
#
# Scenario "a": sipp-scenarios/invite-unauth-probe.xml - one-shot UNAUTHENTICATED
# INVITE to the local test sink (hardcoded 3999 in the scenario itself).
# Detected by the asterisk-unauth-invite jail, which needs the PJSIP protocol
# logger enabled for the attacker's IP - this script turns it on right before
# each rate step's sipp run and off again immediately after, per README
# section 12 (never leave it running, never run it during an authenticated
# test - this script never runs scenario "a" and "b" at the same time, since
# it only ever drives one of them per invocation).
#
# Scenario "b": sipp-scenarios/proxy-rate-probe.xml - fast AUTHENTICATED
# call-rate probe against the 3999 test sink (auto-answers, no softphone
# needed). Detected by the asterisk-invite-rate jail from MKZO_CALL_START
# dialplan log lines - no protocol logger needed.
#
# Each rate step runs sipp with -trace_stat/-stf so the real SuccessfulCall/
# FailedCall counters are read back from SIPp itself (not guessed from exit
# status), the same way tests/credential-stuffing.sh reads real outcomes
# rather than assuming them.
#
# Each step also takes ONE docker-stats snapshot of the pbx container right
# after it finishes - a single point-in-time sample, not an average or peak,
# same caveat already noted in docs/fail2ban-status.md.
#
# Entirely local/offline, same lab network as Scenario C.
#
# Usage:
#   sh tests/rate-ladder.sh a|b [target_host:port]
#
# Env vars:
#   RATES     default "1 3 5 10 20" - calls/second steps to test
#   DURATION  default 12 (seconds) - calls per step = rate * DURATION; kept a
#             bit above the jails' 10s findtime so a ban has a chance to
#             trigger mid-step when Fail2Ban is active
#   DEFENSE   on|off, default "on" - on leaves Fail2Ban running (expect failed
#             calls once a step crosses the jail's threshold); off stops
#             Fail2Ban first and restarts it afterward, for a baseline run
#
# Requires: the attacker container with its TLS client cert (README 5.4) and
# the pbx container built with Fail2Ban (README section 12).

set -eu

SCENARIO="${1:?usage: rate-ladder.sh a|b [target_host:port]}"
TARGET="${2:-172.28.0.10:5061}"
RATES="${RATES:-1 3 5 10 20}"
DURATION="${DURATION:-12}"
DEFENSE="${DEFENSE:-on}"
PBX_CONTAINER="${PBX_CONTAINER:-pbx}"
ATTACKER_CONTAINER="${ATTACKER_CONTAINER:-attacker}"
SINK_EXT="${SINK_EXT:-3999}"
ATTACKER_IP="${ATTACKER_IP:-172.28.0.20}"
ALL_JAILS="asterisk asterisk-invite-rate asterisk-unauth-invite"

# The ban action (iptables-allports) blocks ALL traffic from the attacker IP,
# regardless of which jail triggered it - so every unban below clears all
# three jails, not just the one this script is currently exercising.
# Otherwise a leftover ban from a *different* jail (e.g. left behind by a
# previous scenario A run, or re-triggered when Fail2Ban restarts and
# rescans recent log lines) silently blocks a later scenario B/C run too.
unban_attacker() {
    for j in $ALL_JAILS; do
        docker exec "$PBX_CONTAINER" fail2ban-client set "$j" unbanip "$ATTACKER_IP" >/dev/null 2>&1 || true
    done
}

case "$SCENARIO" in
    a)
        JAIL="asterisk-unauth-invite"
        SCENARIO_FILE="/scenarios/invite-unauth-probe.xml"
        NEEDS_LOGGER=1
        EXTRA_ARGS=""
        ;;
    b)
        JAIL="asterisk-invite-rate"
        SCENARIO_FILE="/scenarios/proxy-rate-probe.xml"
        NEEDS_LOGGER=0
        EXTRA_ARGS="-s $SINK_EXT -au 3002 -ap 3002ab"
        ;;
    *)
        echo "usage: rate-ladder.sh a|b [target_host:port]" >&2
        exit 1
        ;;
esac

RESULTS_CSV="${RESULTS_CSV:-tests/results/rate-ladder-${SCENARIO}-$(date +%Y%m%d-%H%M%S).csv}"
mkdir -p "$(dirname "$RESULTS_CSV")"
echo "rate;total_calls;successful_calls;failed_calls;success_rate_pct;elapsed_s;pbx_cpu_pct;pbx_mem_usage" > "$RESULTS_CSV"

if [ "$DEFENSE" = "off" ]; then
    echo "[*] DEFENSE=off: stopping Fail2Ban in $PBX_CONTAINER for a baseline run"
    docker exec "$PBX_CONTAINER" fail2ban-client stop >/dev/null 2>&1 || true
    sleep 1
else
    echo "[*] DEFENSE=on: Fail2Ban stays active (expect failures once a step crosses the $JAIL threshold)"
fi

for rate in $RATES; do
    calls=$((rate * DURATION))

    if [ "$DEFENSE" = "on" ]; then
        unban_attacker
    fi

    if [ "$NEEDS_LOGGER" = "1" ]; then
        docker exec "$PBX_CONTAINER" asterisk -rx "pjsip set logger host $ATTACKER_IP" >/dev/null 2>&1 || true
    fi

    stat_file="/tmp/rate-ladder-stat-$$.csv"
    log_file="/tmp/rate-ladder-log-$$.log"

    start_ms=$(date +%s%3N)
    timeout $((DURATION + 15)) docker exec "$ATTACKER_CONTAINER" sipp \
        -sf "$SCENARIO_FILE" "$TARGET" -t ln \
        -tls_cert /scenarios/attacker.crt -tls_key /scenarios/attacker.key \
        $EXTRA_ARGS \
        -r "$rate" -m "$calls" -l "$calls" -recv_timeout 3000 \
        -trace_stat -stf "$stat_file" -fd 1 \
        >"$log_file" 2>&1 || true
    end_ms=$(date +%s%3N)
    elapsed_s=$(( (end_ms - start_ms) / 1000 ))

    if [ "$NEEDS_LOGGER" = "1" ]; then
        docker exec "$PBX_CONTAINER" asterisk -rx "pjsip set logger off" >/dev/null 2>&1 || true
    fi

    header_line=$(docker exec "$ATTACKER_CONTAINER" sh -c "head -n1 '$stat_file' 2>/dev/null" || true)
    stats_line=$(docker exec "$ATTACKER_CONTAINER" sh -c "tail -n1 '$stat_file' 2>/dev/null" || true)
    docker exec "$ATTACKER_CONTAINER" rm -f "$stat_file" "$log_file" >/dev/null 2>&1 || true

    successful="NA"
    failed="NA"
    if [ -n "$header_line" ] && [ -n "$stats_line" ]; then
        idx=1
        success_idx=0
        failed_idx=0
        oldifs="$IFS"
        IFS=';'
        for field in $header_line; do
            case "$field" in
                'SuccessfulCall(C)') success_idx=$idx ;;
                'FailedCall(C)') failed_idx=$idx ;;
            esac
            idx=$((idx + 1))
        done
        idx=1
        for field in $stats_line; do
            [ "$idx" = "$success_idx" ] && successful="$field"
            [ "$idx" = "$failed_idx" ] && failed="$field"
            idx=$((idx + 1))
        done
        IFS="$oldifs"
    fi

    total="NA"
    success_pct="NA"
    case "$successful" in
        ''|*[!0-9]*) ;;
        *)
            case "$failed" in
                ''|*[!0-9]*) ;;
                *)
                    total=$((successful + failed))
                    [ "$total" -gt 0 ] && success_pct=$((successful * 100 / total))
                    ;;
            esac
            ;;
    esac

    pbx_stats=$(docker stats --no-stream --format '{{.CPUPerc}};{{.MemUsage}}' "$PBX_CONTAINER" 2>/dev/null || echo "NA;NA")
    pbx_cpu=$(echo "$pbx_stats" | cut -d';' -f1)
    pbx_mem=$(echo "$pbx_stats" | cut -d';' -f2-)

    echo "  rate=$rate calls=$calls -> successful=$successful failed=$failed (${elapsed_s}s, pbx cpu=$pbx_cpu mem=$pbx_mem)"
    echo "$rate;$total;$successful;$failed;$success_pct;$elapsed_s;$pbx_cpu;$pbx_mem" >> "$RESULTS_CSV"
done

echo
if [ "$DEFENSE" = "on" ]; then
    echo "[*] Jail status after the run:"
    docker exec "$PBX_CONTAINER" fail2ban-client status "$JAIL" 2>&1 || true
fi

if [ "$NEEDS_LOGGER" = "1" ]; then
    docker exec "$PBX_CONTAINER" asterisk -rx "pjsip set logger off" >/dev/null 2>&1 || true
fi
if [ "$DEFENSE" = "off" ]; then
    docker exec "$PBX_CONTAINER" fail2ban-client -x start >/dev/null 2>&1 || true
    echo "[*] Fail2Ban restarted"
    # A restart rescans recent log lines, which can immediately re-ban the
    # attacker IP from the burst this run just generated - clear that too.
    sleep 1
fi
echo "[*] Clearing any test ban and restoring state"
unban_attacker

echo "[*] Results written to $RESULTS_CSV"
