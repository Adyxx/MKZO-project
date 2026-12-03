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

### Omezený test SPIT

Scénář [`sipp-scenarios/proxy.xml`] posílá autentizovaný INVITE jako účet 3002 na registrovaný
softphone 3000, přehraje ukázkové RTP audio a hovor ukončí. Pro ověřovací běh je limit
nastaven na jeden hovor (`-m 1`); nejde o flood ani o měření výkonu.

```bash
docker compose build sipp
docker compose up -d --force-recreate sipp
docker exec attacker sipp \
  -sf /scenarios/proxy.xml 172.28.0.10:5061 -t ln \
  -tls_cert /scenarios/attacker.crt -tls_key /scenarios/attacker.key \
  -s 3000 -au 3002 -ap 3002ab -m 1
```

Před testem musí být účet 3000 přihlášený a připravený hovor přijmout. Účet 3002 je
autentizační identita SIPp; nemusí být přihlášen jako softphone, protože registrace a
autentizace INVITE jsou samostatné SIP transakce. Cílem zůstává privátní
adresa PBX `172.28.0.10`, nikoliv školní nebo veřejný SIP server.

### Fáze 1 — TLS

1. Vlastní **CA**, **serverový certifikát** pro Asterisk a klientský certifikát pro SIPp
   (OpenSSL) — postup v [`README.md`] sekce 5.
2. `[transport-tls]` na 5061, endpointy přijímají UDP i TLS (srovnání).
3. Stejný scénář přes TLS (`-t ln` + klientský cert):

```bash
docker exec attacker sipp \
  -sf /scenarios/proxy.xml 172.28.0.10:5061 -t ln \
  -tls_cert /scenarios/attacker.crt -tls_key /scenarios/attacker.key \
  -s 3000 -au 3002 -ap 3002ab -m 1
```

### Fáze 2 — Obrana (Fail2Ban)

**Implementováno:**
- Fail2Ban běží v kontejneru PBX; Asterisk zapisuje bezpečnostní události do
  `/var/log/asterisk/security` a značky autentizovaných začátků hovorů do
  `/var/log/asterisk/calls`.
- Jail `asterisk` blokuje po 5 autentizačních chybách ze zdrojové IP během 10 minut na 10 minut.
- Jail `asterisk-invite-rate` blokuje po 10 hovorech dosažených do dialplanu ze zdrojové IP
  během 10 sekund na 10 minut.
- Jail `asterisk-unauth-invite` počítá požadavky INVITE z PJSIP protokolového logu a blokuje
  po 10 požadavcích ze zdrojové IP během 10 sekund na 10 minut. Protokolové logování je
  standardně vypnuté; pro omezený test se dočasně zapíná pouze pro SIPp IP `172.28.0.20`,
  protože může zachytit celé SIP zprávy včetně autentizačních údajů.
- Opakovatelný syntetický test `tests/fail2ban-smoke.sh` ověřuje všechny tři filtry a akce
  v kontejneru bez síťového provozu. Běžný hovor také ověřil vznik značky `MKZO_CALL_START`.
- Omezený test Scénáře A poslal deset neautentizovaných INVITE požadavků z SIPp na lokální
  extension 3999 přes TLS; SIPp obdržel deset odpovědí `401` a Fail2Ban automaticky zablokoval
  zdroj `172.28.0.20`. Detektor rozlišuje metodu podle dvojice řádků PJSIP loggeru, nikoliv
  podle obecné události `ChallengeSent`.
- Lokální testovací extension 3999 automaticky odpovídá bez softphone. Deset omezených SIPp
  volání na tuto extension ověřilo automatický ban zdroje `172.28.0.20`.
- Ověřen je také omezený SIPp test chybné autentizace REGISTER: pět pokusů s jedním pevným
  neplatným heslem vůči účtu 3002 a privátnímu PBX vyvolalo pět událostí
  `ChallengeResponseFailed` a automatický ban `172.28.0.20`. Nejde o slovníkový útok ani
  credential stuffing.
- Brána Dockeru `172.28.0.1` je vynechána z banů, protože přes ni přicházejí Windows softphony.

**Zbývá pro úplné vyhodnocení fáze:**
- Zaznamenaný běh přes extension 3999 je funkční ověření automatického banu, nikoliv
  benchmark: SIPp obdržel deset `200` odpovědí na INVITE a Asterisk zapsal deset událostí.
  Fail2Ban následně zablokoval `172.28.0.20`; SIPp nedostal `200` odpovědi na BYE a jeho
  závěrečná statistika proto označila hovory jako neúspěšné. Nebyl změřen čas do banu ani
  CPU/RAM.
- Stávající `proxy.xml` je omezen na ověření jednoho autentizovaného hovoru (`-m 1`); tento
  běh neprokazuje rate-limit ban.
- Omezený test REGISTER ověřil funkčnost auth jailu, nikoliv credential stuffing ani
  více účtů. Nebyl změřen čas do banu ani CPU/RAM.
- Protokolové logování pro scénář A je aktivní pouze během explicitního testu; při vypnutém
  PJSIP loggeru jail nevidí neautentizované INVITE požadavky. Jde o omezený laboratorní test,
  nikoliv trvale aktivní detekci ani produkční doporučení.
- Zaznamenávat skutečné výsledky SIPp, log události, stav Fail2Ban a CPU/RAM z `docker stats`.
  Jednorázový odečet `docker stats` není průměr ani maximum; syntetický smoke test není
  výkonové měření.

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

### Efektivita Fail2Ban

*TODO: doplnit skutečně naměřená data až po definici a provedení testů. Dosavadní smoke test
ověřuje pouze regex, práh a firewallovou akci se syntetickými logy; nejde o výkonové výsledky.*

---

## e) Reference

- SIPp dokumentace — https://sipp.readthedocs.io/
- RFC 3261 — SIP: Session Initiation Protocol
- RFC 3711 — SRTP (Secure RTP)
- Asterisk PJSIP / TLS dokumentace
- fail2ban dokumentace
- Přednáška 9 — SPIT/TDoS *(doplnit odkaz/číslo)*
