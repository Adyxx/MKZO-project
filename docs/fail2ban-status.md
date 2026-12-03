# Fail2Ban implementation status

Internal progress overview for the A/B/C lab scenarios. The README remains the operational
guide for setup and running the tests: [README.md](../README.md#12-fail2ban-authentication-and-invite-rate-defenses).

Status reflects the bounded tests completed in this Docker lab as of 2026-12-03. These are
functional checks, not performance benchmarks.

## Summary

| Scenario | Implemented and verified | Remaining limitations |
|---|---|---|
| **A — unauthenticated INVITE** | `asterisk-unauth-invite` counts method-specific PJSIP request logs. Ten bounded unauthenticated INVITEs from SIPp triggered an automatic ban. | Detection only runs while the targeted PJSIP protocol logger is enabled. It is off by default because it logs complete SIP messages. A always-on, privacy-conscious INVITE event source is needed for continuous detection. |
| **B — authenticated SPIT / call rate** | `proxy.xml` authenticates as 3002 and places calls with sample RTP audio. `asterisk-invite-rate` bans after ten authenticated call starts in ten seconds. Ten bounded calls to sink 3999 triggered the ban. | Rate-ban test uses a local auto-answer sink, not a campaign against a registered softphone. No capacity or call-quality under-load results. |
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
- Define comparable test runs with relevant protection enabled and disabled, including a
  controlled rate ladder.
- Record attempted and accepted requests/calls, time-to-ban, CPU and memory using a repeatable
  measurement method.
- Keep the exact commands/configuration with raw results. No comparative dataset or graph-ready
  measurements currently exist.

The procedures and expected outcomes for running each current test are in the README's
[Fail2Ban test guide](../README.md#12-fail2ban-authentication-and-invite-rate-defenses).
