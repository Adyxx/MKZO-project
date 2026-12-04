# Fail2Ban implementation status

Internal progress overview for the A/B/C lab scenarios. The README remains the operational
guide for setup and running the tests: [README.md](../README.md#12-fail2ban-authentication-and-invite-rate-defenses).

The results below include bounded functional checks completed on 2026-12-03 and 2026-12-04.
They are not performance benchmarks.

## Summary

| Scenario | Implemented and verified | Remaining limitations |
|---|---|---|
| **A — unauthenticated INVITE** | `asterisk-unauth-invite` counts method-specific PJSIP request logs. Ten bounded unauthenticated INVITEs from SIPp triggered an automatic ban. | Detection only runs while the targeted PJSIP protocol logger is enabled. It is off by default because it logs complete SIP messages. A always-on, privacy-conscious INVITE event source is needed for continuous detection. |
| **B — authenticated SPIT / call rate** | `proxy.xml` authenticates as 3002 and places calls with sample RTP audio. `proxy-rate-probe.xml` provides short authenticated calls for bounded rate checks. `asterisk-invite-rate` bans after ten authenticated call starts in ten seconds. | Rate-ban test uses a local auto-answer sink, not a campaign against a registered softphone. No capacity or call-quality under-load results. |
| **C — failed REGISTER authentication** | Five bounded invalid REGISTER authentications from one source triggered the existing Asterisk authentication jail. | This is not a multi-account credential-stuffing test; no account/password list or CSV is used. |

All three jails have a synthetic smoke test that checks filter thresholds and firewall actions
without SIP traffic. The bounded live scenarios verify the log-to-jail-to-firewall path.

## Configuration at a glance

- `asterisk`: five authentication failures per source in ten minutes; ten-minute ban.
- `asterisk-invite-rate`: ten authenticated call starts per source in ten seconds; ten-minute
  ban.
- `asterisk-unauth-invite`: ten logged INVITEs per source in ten seconds; ten-minute ban.
- All jails use an all-ports iptables action inside the PBX container.
- Docker gateway `172.28.0.1` is excluded because Windows softphones share that apparent
  source. The SIPp test client uses `172.28.0.20`.

## Verified live results

- **2026-12-04 smoke test:** `sh tests/fail2ban-smoke.sh` passed against the built image.
  The PBX reported Asterisk 22.12.0, all three jails were loaded, and the synthetic test
  verified each threshold and firewall ban action.
- **2026-12-04 Scenario C:** five capped TLS REGISTER attempts with one invalid dummy password
  each received the expected `401`; Asterisk logged five `ChallengeResponseFailed` events and
  Fail2Ban banned `172.28.0.20`. The test ban was removed afterward.
- **2026-12-04 Scenario B:** ten capped authenticated calls at configured `-r 2` reached the
  local sink and produced ten `MKZO_CALL_START` events. Fail2Ban banned `172.28.0.20` at
  09:01:39.554 after the tenth event; the first event was logged at 09:01:32. The calls received
  `200` for INVITE, but banning interrupted BYE cleanup, so SIPp reported ten failed calls.
  The test ban was removed afterward; this is a functional ban check, not a completed-call or
  capacity result.
- A baseline attempt with the original audio `proxy.xml` temporarily exempted only
  `172.28.0.20` from the call-rate jail. The dialplan logged ten call starts, but SIPp reported
  only six completed calls because four were still in the scenario's six-second audio pause
  when its `-m 10` call-generation cap ended the run. This is not a valid protection comparison.
  `sipp-scenarios/proxy-rate-probe.xml` now provides an immediate authenticated BYE flow for
  bounded rate measurements.
- **Initial Scenario B rate comparison:** the same 10-call `proxy-rate-probe.xml` run at
  configured `-r 2` completed 10/10 calls both when `172.28.0.20` was temporarily ignored by
  only the call-rate jail and with the jail active. With protection active, Fail2Ban banned
  the source after the tenth call-start event at 09:05:13.592, about 6.8 seconds after SIPp
  started; the test ban was then removed. This is one bounded functional comparison, not a
  rate ladder or a performance result.

| Scenario B run | Call-rate jail | SIPp calls attempted | Calls completed | Time to ban |
|---|---|---:|---:|---|
| Baseline; test IP temporarily ignored | No ban for test IP | 10 | 10 | Not applicable |
| Protected | Enabled | 10 | 10 | About 6.8 s from SIPp start |

Both runs used the local sink `3999`, authenticated account `3002`, and configured `-r 2`.
The baseline ignore was removed immediately after its run. These figures are a single
functional comparison, not a capacity measurement.

- **2026-12-04 metadata-only INVITE probe:** one unauthenticated INVITE with PJSIP protocol
  logging off received `401`. The security log recorded only generic `ChallengeSent`, without
  the request method; no always-on, method-aware detection source was established.

- **A:** SIPp sent ten unauthenticated TLS INVITEs to test extension 3999 and received ten
  `401` challenges. The jail recorded ten failures and banned `172.28.0.20`. PJSIP tracing was
  turned off and the test ban was removed afterward.
- **B:** SIPp authenticated as 3002 and sent ten calls to extension 3999. Asterisk logged the
  call starts and the jail banned `172.28.0.20`. The ban interrupted BYE cleanup, so SIPp's
  final call summary reported failures despite receiving `200` for the INVITEs. This did not
  measure completed-call capacity.
- **C:** SIPp made five REGISTER attempts with one fixed invalid password. Asterisk logged five
  `ChallengeResponseFailed` events and the auth jail banned `172.28.0.20`. SIPp's successful
  scenario count meant it received the expected responses; no registration succeeded.

## Work still needed for Phase 2 evaluation

- Find or implement a privacy-conscious INVITE event source for A that does not require
  persistent full-protocol logging.
- Decide whether C should include a safely bounded, lab-only multi-account scenario. The
  current test intentionally does not implement credential stuffing.
- Extend the initial Scenario B comparison across the controlled rate ladder with and without
  the call-rate jail.
- Record attempted and accepted requests/calls, time-to-ban, CPU and memory using a repeatable
  measurement method.
- Keep the exact commands/configuration with raw results. Only one B comparison point exists;
  there is no multi-rate dataset or graph-ready performance data yet.
- The calls log may contain NUL bytes after PJSIP protocol tracing; use `grep -a` when inspecting
  it so matches are written to standard output and can be piped.

The procedures and expected outcomes for running each current test are in the README's
[Fail2Ban test guide](../README.md#12-fail2ban-authentication-and-invite-rate-defenses).
