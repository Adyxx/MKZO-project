#!/bin/sh
set -eu

image="${1:-mkzo-project-asterisk:latest}"

docker run --rm -i --network none --cap-add NET_ADMIN "$image" sh -s <<'CONTAINER'
set -eu

auth_ip=192.0.2.123
call_ip=192.0.2.124

fail2ban-client -x start
trap 'fail2ban-client stop >/dev/null 2>&1 || true' EXIT

for i in 1 2 3 4 5; do
    printf '[%s] SECURITY[123]: res_security_log.c: SecurityEvent="InvalidPassword",RemoteAddress="IPV4/TLS/%s/5061"\n' \
        "$(date '+%F %T')" "$auth_ip" >> /var/log/asterisk/security
done

for i in 1 2 3 4 5 6 7 8 9 10; do
    printf '[%s] VERBOSE[123] pbx.c: MKZO_CALL_START source=%s:40000 extension=3001\n' \
        "$(date '+%F %T')" "$call_ip" >> /var/log/asterisk/calls
done

sleep 3

auth_status="$(fail2ban-client status asterisk)"
call_status="$(fail2ban-client status asterisk-invite-rate)"

printf '%s\n' "$auth_status"
printf '%s\n' "$call_status"

printf '%s\n' "$auth_status" | grep -Fq "$auth_ip" || {
    printf 'Authentication jail did not ban %s\n' "$auth_ip" >&2
    exit 1
}

printf '%s\n' "$call_status" | grep -Fq "$call_ip" || {
    printf 'Call-rate jail did not ban %s\n' "$call_ip" >&2
    exit 1
}

printf 'Fail2Ban smoke test passed.\n'
CONTAINER
