# Advanced configuration of the SIPp generator from the security point of view

> Pracovní kostra dokumentace podle zadání (body a–e). Vyplněné části odpovídají tomu,
> co je k dnešnímu dni hotové; `TODO:` značí, co ještě chybí.

## a) Title

**Advanced configuration of the SIPp generator from the security point of view**

Autoři: *(doplnit)* — rozdělení práce viz [Plan-projektu].

---

## b) Popis tématu

Cílem je ukázat **SIPp jako nástroj pro bezpečnostní testování VoIP** — generování útoků
na SIP PBX a analýzu, čím se proti nim bránit. Dvě vrstvy obrany řeší **různé problémy**:

- **TLS = důvěrnost přenosu.** Šifruje SIP signalizaci na drátě (credentials, SDP). Chrání
  před odposlechem, ale *neřeší* zneužití legitimního přístupu.
- **Rate-limiting / fail2ban = obsahová obrana proti zneužití.** Nehledí na šifrování, ale
  na *chování* — příliš mnoho neúspěšných REGISTER / INVITE za časové okno → ban IP. Chrání
  před (T)DoS, SPIT a brute-force, ale *neřeší* odposlech.

Testované útoky (SIPp scénáře):
- **SPIT** (Spam over Internet Telephony) — automatizované nevyžádané hovory s audiem
- **(T)DoS** — zahlcení PBX záplavou INVITE
- **REGISTER brute-force / credential stuffing** — hádání hesel

*TODO: doplnit kontext z přednášky 9 (SPIT/TDoS definice, motivace).*

---

## c) Task solution

### Architektura

Docker Compose, dvě služby na bridge síti `172.28.0.0/24`:

| Služba | Kontejner | IP | Role |
|---|---|---|---|
| Asterisk 22 | `pbx` | `172.28.0.10` | SIP PBX (cíl) — UDP 5060, TLS 5061, RTP 10000–10100 |
| SIPp | `attacker` | `172.28.0.20` | generátor útoku |

Účty: `3000`, `3001` (oběti / softphony), `3002` (identita útočníka).
Konfigurace: [`asterisk-config/pjsip.conf`], [`asterisk-config/extensions.conf`],
[`asterisk-config/rtp.conf`], [`docker-compose.yml`].

### Fáze 0 — základní SPIT (bez šifrování)

SIPp scénář [`sipp-scenarios/proxy.xml`]: autentizovaný INVITE (jako 3002) na oběť 3000,
přehrání audia z `g711a.pcap`, BYE. Ověřeno: INVITE→401→auth→180→200→audio→BYE.

```bash
docker exec -w /scenarios attacker sipp -sf /scenarios/proxy.xml 172.28.0.10:5060 \
  -s 3000 -au 3002 -ap 3002ab -m 1
```

### Fáze 1 — TLS

1. Vlastní **CA** + **serverový cert** pro Asterisk + **klientský cert** pro SIPp
   (vše OpenSSL, podepsané CA) — postup v [`README.md`] sekce 5.
2. `[transport-tls]` na 5061, endpointy přijímají UDP i TLS (srovnání).
3. Stejný scénář přes TLS (`-t ln` + klientský cert):

```bash
docker exec -w /scenarios attacker sipp -sf /scenarios/proxy.xml 172.28.0.10:5061 -t ln \
  -tls_cert /scenarios/attacker.crt -tls_key /scenarios/attacker.key \
  -s 3000 -au 3002 -ap 3002ab -m 1
```

### Fáze 2 — Obrana (fail2ban)

*TODO: instalace fail2ban, filter (regex na 401/INVITE), jail (maxretry/findtime/bantime),
ban akce. Scénáře A (flood) a C (brute-force CSV).*

---

## d) Výsledky

### TLS before / after (Wireshark, capture na `br-<id>`)

**UDP (5060) — before:**
- INVITE: `Authorization` hlavička čitelná (`username=3002`, realm, nonce, digest)
- SDP čitelné (IP, port, `PCMA/8000`)
- RTP přehratelné (*Telephony → RTP → Play*)
- *Screenshot: `screenshots/spit-udp-sip.png`, `screenshots/spit-udp-rtp.png`*
- *Capture: `captures/spit-udp.pcapng`*

**TLS (5061) — after:**
- **Handshake čitelný** (plaintext): TLS verze, cipher suite, serverový cert `CN=localhost` / issuer `MKZO Local CA`
- **Application Data šifrovaná** (SIP nečitelné — žádné credentials/SDP)
- *Telephony → VoIP Calls* prázdné
- Nuance: **RTP médium zůstává plaintext** i přes TLS (`-t ln` šifruje jen signalizaci)
  → motivace pro **SRTP**
- *Screenshot: `screenshots/spit-tls-handshake.png`, `screenshots/spit-tls-appdata.png`*
- *Capture: `captures/spit-tls.pcapng`*
- *TODO: doplnit konkrétní TLS verzi + cipher suite ze Server Hello.*

### fail2ban efektivita

*TODO: graf/tabulka — osa X = CPS/čas, osa Y = úspěšné hovory/pokusy; křivka bez ochrany vs. s ochranou.*

---

## e) Reference

- SIPp dokumentace — https://sipp.readthedocs.io/
- RFC 3261 — SIP: Session Initiation Protocol
- RFC 3711 — SRTP (Secure RTP)
- Asterisk PJSIP / TLS dokumentace
- fail2ban dokumentace
- Přednáška 9 — SPIT/TDoS *(doplnit odkaz/číslo)*
