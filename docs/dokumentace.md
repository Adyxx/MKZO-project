# Advanced configuration of the SIPp generator from the security point of view

> Pracovní kostra dokumentace podle zadání (body a–e). Vyplněné části odpovídají tomu,
> co je k dnešnímu dni hotové; `TODO:` značí, co ještě chybí.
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

### Bonus: Caller ID spoofing a fuzzing

*Doplňkové testy nad rámec fázovaného plánu (ne vlastní „Fáze" výše) — levné, vysoká
návaznost na zadání (vishing/SPIT a odolnost proti poškozeným zprávám).*

**Caller ID spoofing / vishing probe**

- Scénář `sipp-scenarios/callerid-spoof.xml`, odvozený z `proxy.xml` (stejný autentizovaný
  INVITE flow, útočník autentizovaný jako 3002) — mění se jen identity hlavičky:
  - `From` display name `"Banka"` (uživatelská část URI zůstává `3002`, protože ji Asterisk
    používá k namapování na endpoint/autentizaci — v configu není `identify` sekce podle IP).
  - `P-Asserted-Identity: "Banka - oddeleni bezpecnosti" <sip:0800123456@...>` — samostatná
    hlavička s plně vymyšleným číslem.
- Mechanické ověření (`pjsip set logger on` + grep logu, bez nutnosti softphonu) potvrdilo, že
  Asterisk přijme podvržený `From` display name beze změny a **přepošle ho dál** v odchozím
  INVITE registrovanému softphonu oběti.
- `P-Asserted-Identity` naopak **k oběti nedojde** — v odchozím INVITE hlavička chybí. Důvod:
  `trust_id_inbound` není pro endpoint 3002 v `pjsip.conf` nastaveno (výchozí `no`), takže
  Asterisk identitu z tohoto endpointu nepovažuje za důvěryhodnou a nešíří ji dál. To rozlišuje
  dvě věci, které laicky splývají pod „caller ID": zobrazované jméno volajícího (From display
  name) jde v této konfiguraci podvrhnout bez omezení; silnější mechanismus identity
  (P-Asserted-Identity, RFC 3325) je ve výchozím stavu Asterisku chráněný per-endpoint
  nastavením důvěry.
- Hovor při testu skutečně zazvonil na reálně registrovaném softphonu oběti (účet 3000,
  `172.28.0.1:37161`) — `180 Ringing` zachyceno v logu i ve výstupu SIPp.

Screenshot MicroSIP (`docs/screenshots/callerid-spoof.png`) potvrzuje spoof i na úrovni UI
klienta — v historii hovorů je příchozí (zrušený) hovor veden jako **„Banka" / 3002**, přesně
podvržené jméno, nikoli žádné honest označení útočníka.

Spuštění (vyžaduje běžící, registrovaný softphone na účtu 3000):
```
docker exec attacker sipp \
  -sf /scenarios/callerid-spoof.xml 172.28.0.10:5061 -t ln \
  -tls_cert /scenarios/attacker.crt -tls_key /scenarios/attacker.key \
  -s 3000 -au 3002 -ap 3002ab -m 1 -trace_err
```

**Fuzzing: poškozené SIP zprávy**

Tři scénáře s úmyslně poškozenými hlavičkami/tělem:
- `fuzz-missing-callid.xml` — REGISTER bez hlavičky `Call-ID` (RFC 3261 §8.1.1.4 ji vyžaduje
  povinně).
- `fuzz-long-header.xml` — REGISTER s hlavičkou `User-Agent` dlouhou 6000 znaků, přes TLS/TCP
  (bez UDP fragmentace, která by test znehodnotila).
- `fuzz-broken-sdp.xml` — autentizovaný INVITE (stejný auth flow jako `proxy.xml`) s tělem SDP
  nahrazeným nesmyslným textem bez `v=`/`o=`/`s=`/`m=` řádků, se správnou `Content-Length`
  (poškozený je obsah, ne rámování zprávy).

Žádný ze tří testů nezpůsobil pád ani restart PBX — `asterisk -rx "core show uptime"` potvrdil
nepřerušený běh po všech bězích. Výsledky jednotlivě viz d) Výsledky.

Spuštění:
```
docker exec attacker sipp -sf /scenarios/fuzz-missing-callid.xml 172.28.0.10:5061 -t ln \
  -tls_cert /scenarios/attacker.crt -tls_key /scenarios/attacker.key \
  -s 3002 -m 1 -trace_err -recv_timeout 3000

docker exec attacker sipp -sf /scenarios/fuzz-long-header.xml 172.28.0.10:5061 -t ln \
  -tls_cert /scenarios/attacker.crt -tls_key /scenarios/attacker.key \
  -s 3002 -m 1 -trace_err -recv_timeout 3000

docker exec attacker sipp -sf /scenarios/fuzz-broken-sdp.xml 172.28.0.10:5061 -t ln \
  -tls_cert /scenarios/attacker.crt -tls_key /scenarios/attacker.key \
  -s 3000 -au 3002 -ap 3002ab -m 1 -trace_err -recv_timeout 3000
```

---

## d) Výsledky

### TLS before / after (Wireshark, capture na `br-<id>`)

**UDP (5060) — before:**
- INVITE: `Authorization` hlavička čitelná v plaintextu (`username="3002"`, `realm="asterisk"`,
  `nonce`, `cnonce`, digest response, `algorithm=MD5`)
- RTP přehratelné/čitelné — payload type `ITU-T G.711 PCMA (8)`, surová data vidět přímo
  v protokolovém stromu

![UDP: čitelná Authorization hlavička](screenshots/spit-udp-sip.png)

![UDP: čitelné RTP (G.711 PCMA, nešifrováno)](screenshots/spit-udp-rtp.png)

*Capture: `captures/spit-udp.pcapng`*

**TLS (5061) — after:**
- **Handshake čitelný** (plaintext) — `Server Hello`: **TLS 1.2** (`0x0303`), cipher suite
  **`TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`** (`0xc030`)
- **Certificate** handshake message: server cert vydaný lokální CA, `issuer: CN=MKZO Local CA`
- Po handshake: **Application Data šifrovaná** (SIP nečitelné — žádné credentials/SDP přímo
  v paketu, na rozdíl od UDP běhu výše)
- Nuance: **RTP médium zůstává plaintext** i přes TLS (`-t ln` šifruje jen signalizaci)
  → motivace pro **SRTP**

![TLS: čitelný Server Hello (verze, cipher suite)](screenshots/spit-tls-handshake1.png)

![TLS: čitelný Certificate (issuer MKZO Local CA)](screenshots/spit-tls-handshake2.png)

*Capture: `captures/spit-tls.pcapng`*

*TODO: screenshot šifrovaných Application Data paketů (ukázat, že na rozdíl od předchozích
dvou obrázků zde Wireshark nerozbalí žádný SIP strom, jen `Transport Layer Security →
Encrypted Application Data`). Postup bez GUI automatizace:*
1. *`docker cp` nebo zkopíruj `docs/captures/spit-tls.pcapng` někam, kam máš čtecí přístup.*
2. *Otevři ho ve Wiresharku a do filtru napiš `tls.record.content_type == 23` (Application
   Data) — Enter.*
3. *Klikni na první vyfiltrovaný paket, rozbal `Transport Layer Security` ve stromu dole
   (šipka vlevo), žádné SIP hlavičky by neměly jít rozbalit.*
4. *Screenshot okna (např. `Spectacle` → "Snímek okna" / `PrtScn`), ulož jako
   `docs/screenshots/spit-tls-appdata.png`.*

### Efektivita Fail2Ban

Naměřeno pomocí `tests/rate-ladder.sh` (scénáře A, B) a `tests/credential-stuffing.sh`
(scénář C), vždy jako pár běhů `DEFENSE=on` / `DEFENSE=off` nad stejným útokem. Všechny
běhy přes TLS (5061), lokálně, bez přístupu k Internetu. Surová data:
`tests/results/rate-ladder-a-*.csv`, `tests/results/rate-ladder-b-*.csv`,
`tests/results/credential-stuffing-*.csv`.

**Scénář A — neautentizovaný INVITE flood** (`invite-unauth-probe.xml`, jail
`asterisk-unauth-invite`, práh 10 požadavků / 10 s → ban 10 min):

| Rate (c/s) | Úspěšné (s obranou) | Úspěšné (bez obrany) | Čas do ukončení s obranou |
|---|---|---|---|
| 1  | 10 | 12 (100 %) | 12 s |
| 3  | 9  | 35 (97 %)  | 7 s  |
| 5  | 11 | 60 (100 %) | 6 s  |
| 10 | 5  | 51 (43 %)  | 6 s  |
| 20 | 1  | 59 (25 %)  | 4 s  |

S aktivním Fail2Ban se počet úspěšných požadavků drží kolem prahu jailu (~10) bez ohledu
na útočný rate — rostoucí rate nezvýší počet průchozích požadavků, jen zkrátí čas do
zablokování (12 s → 4 s). Bez obrany klesá úspěšnost u vysokých rate i bez Fail2Ban:
to je výkonový strop útočícího SIPp procesu (nové TLS spojení na každý hovor), ne
vlastnost PBX — viz omezení níže.

**Scénář B — autentizovaný call-rate (SPIT)** (`proxy-rate-probe.xml`, jail
`asterisk-invite-rate`, práh 10 hovorů / 10 s → ban 10 min):

| Rate (c/s) | Úspěšné (s obranou) | Úspěšné (bez obrany) |
|---|---|---|
| 1  | 10 (83 %) | 12 (100 %) |
| 3  | 5 (14 %)  | 36 (100 %) |
| 5  | 0 (0 %)   | 58 (97 %)  |
| 10 | 0 (0 %)   | 25 (21 %)  |
| 20 | 0 (0 %)   | 1 (0.4 %)  |

Při rate 5 c/s a výše s aktivním Fail2Ban neprojde prakticky žádný hovor, zatímco bez
obrany projde (97 %) — jasný efekt obrany v pásmu, kde ještě není útočník sám o sobě
limitován. Nad ~10 c/s klesá i baseline (bez obrany), protože plný autentizovaný
hovor (INVITE/401/INVITE/200/ACK/BYE + SDP) je na vygenerování násobně dražší než
holý INVITE ze scénáře A.

**Scénář C — credential stuffing na REGISTER** (`register-auth-failure.xml`, jail
`asterisk`, práh 5 chyb / 10 min → ban 10 min), 21 pokusů (3 účty × 7 hesel):

| | Úspěšně doručeno (401) | Zablokováno |
|---|---|---|
| S obranou  | 5 / 21 (24 %)  | 16 / 21 |
| Bez obrany | 21 / 21 (100 %) | 0 / 21 |

Ban nastal přesně po 5. pokusu, jak odpovídá `maxretry=5` jailu `asterisk`.

**Omezení měření:**
- `docker stats` byl u scénářů A/B odečten jednorázově po každém kroku (ne průměr/špička
  za běh) — CPU PBX zůstal ve všech krocích nízký (≤5 %), paměť stabilní (~100–140 MiB);
  neukazuje to zátěž útočícího SIPp procesu ani okamžik těsně před banem.
- Vysoké rate u scénářů A/B (10–20 c/s) narážejí i bez obrany na výkonový strop
  útočícího SIPp kontejneru (nové TLS spojení/autentizovaný hovor na každý pokus), ne na
  kapacitu PBX — baseline proto u těchto rate neukazuje čistě 100 % a číslo samo o sobě
  nelze interpretovat jako "to je maximum, které PBX zvládne".

### Bonus: Caller ID spoofing a fuzzing — výsledky

**Caller ID spoofing — log evidence**

Odchozí INVITE Asterisku na registrovaný softphone oběti (`172.28.0.1:37161`), zachyceno
`pjsip set logger on` v `/var/log/asterisk/calls` — podvržené jméno prochází beze změny,
`P-Asserted-Identity` naopak chybí (porovnej s hlavičkami, které útočník skutečně poslal,
výše v c)):

```
INVITE sip:3000@172.28.0.1:37161;ob SIP/2.0
...
From: "Banka" <sip:3002@172.28.0.10>;tag=c8e9e933-f03c-426e-9d3b-8c9292f1d4b4
To: <sip:3000@172.28.0.1;ob>
Contact: <sip:asterisk@172.28.0.10:5060>
...
```

![MicroSIP: příchozí hovor v historii veden jako "Banka" / 3002](screenshots/callerid-spoof.png)

**Fuzzing — výsledky**

| Scénář | Vstup | Reakce Asterisku | Pád/nestabilita? |
|---|---|---|---|
| `fuzz-missing-callid.xml` | REGISTER bez `Call-ID` | **žádná odpověď** (SIPp: timeout) — požadavek se neobjevil ani v paketovém výpisu `pjsip set logger`, tiché zahození před úrovní transakční logiky | ne |
| `fuzz-long-header.xml` | REGISTER s `User-Agent` 6000 znaků | `401 Unauthorized` — totožné s běžným REGISTER, žádný limit délky | ne |
| `fuzz-broken-sdp.xml` | autentizovaný INVITE, tělo SDP bez `v=/o=/s=/m=` řádků | `400 Bad Request`, `Warning: 399 SIP "Invalid SDP time line (PJMEDIA_SDP_EINTIME)"` — PJMEDIA parser přesně určí chybějící `t=` řádek | ne |

Přesná odpověď na poškozené SDP ze `/var/log/asterisk/calls`:

```
SIP/2.0 400 Bad Request
...
CSeq: 2 INVITE
Warning: 399 SIP "Invalid SDP time line (PJMEDIA_SDP_EINTIME)"
Server: Asterisk PBX 22.12.0
```

Shrnutí: Asterisk/PJSIP zvládá všechny tři druhy poškození bez pádu. Chybějící povinná
hlavička vede k tichému zahození (žádná odpověď, žádný log záznam) — z pohledu útočníka
nerozlišitelné od výpadku sítě. Nadměrně dlouhá hlavička je zpracována bez problému. Poškozené
SDP je jediný případ s explicitní, specifickou chybovou odpovědí (400 + PJMEDIA diagnostika).

---

## e) Reference

- SIPp dokumentace — https://sipp.readthedocs.io/
- RFC 3261 — SIP: Session Initiation Protocol
- RFC 3711 — SRTP (Secure RTP)
- Asterisk PJSIP / TLS dokumentace
- fail2ban dokumentace
- Přednáška 9 — SPIT/TDoS
