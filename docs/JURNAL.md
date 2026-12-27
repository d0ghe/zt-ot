# Jurnal

Ce am făcut la fiecare fază, de ce am ales așa, ce nu a mers și cum am reparat. Documentele
tehnice (`ARCHITECTURE.md`, `DETECTION.md` etc.) spun *cum e* sistemul; aici scriu *de ce* a
ajuns așa, inclusiv fundăturile, ca să nu le reparcurgem.

---

## Faza 8 — Detecția (IDS + corelare + SIEM)

### Ideea

Fazele 1–6 fac planul de control: PDP decide, PEP proxyează. Problema: nu văd un dispozitiv
care îi ignoră. Un laptop băgat în switch-ul celulei, sau un PLC compromis, e *în interiorul*
zonei de încredere și vorbește direct cu vecinii, fără PEP, fără login. Asta e exact granița pe
care `THREAT-BOUNDARY.md` o marchează. Faza 8 pune ochi pe ea: senzor pe fir (Suricata),
corelare cu jurnalul PDP, și un SIEM (Wazuh) ca front-end.

### Unde ascultăm — și ce nu a mers prima dată

Fiecare celulă e un bridge Docker. Am vrut să ascult traficul dintre containere ca pe un port
SPAN/mirror de switch, fără să stau în calea traficului.

- **Fundătură 1:** am crezut că nu pot capta traficul unicast dintre containere pe bridge. De
  fapt mergea — mă păcăleau două lucruri: limita `-c` de la `tcpdump` (se oprea devreme) și o
  cursă la descărcarea imaginii. După ce le-am eliminat, captura pe interfața master a bridge-ului
  a văzut tot (am prins 30 de pachete de probă). **Soluția:** Suricata cu `network_mode: host`
  ascultă pe `ztot-c1/2/3`, bridge-uri cu nume fix prin `com.docker.network.bridge.name`.
- **Fundătură 2:** captura dintr-un network namespace separat a eșuat — dar nu din cauza
  rețelei, ci pentru că `apk add tcpdump` nu ajungea la internet pe o rețea `internal`. Irelevant
  pentru soluția finală.

### Regulile Suricata

Cinci reguli (SID 3100001–3100005): acces la portul de control fără PEP, recon, scriere Modbus,
scriere S7, stop/program S7.

- **De ce variabile** (`$PLC_NET`, `$PEPS`, `$PLC_PORTS`) în loc de IP-uri fixe: același fișier
  merge la orice adresare; valorile vin prin `--set` din compose.
- **De ce rate-limit** pe 3100001 și 3100002: o sursă care scanează = un incident, nu unul per
  port. Altfel inundă SIEM-ul cu alarme pentru același atacator. (Asta a avut o consecință la
  măsurare — vezi mai jos.)
- **Fundătură:** Suricata intra în crash-loop. Cauza: `--set stats.enabled=false` intra în
  conflict cu sub-output-ul implicit de stats din eve-log (`E: eve-log.stats`). **Soluția:** am
  scos acel `--set`; stats pornit e inofensiv, corelatorul oricum filtrează doar `event_type ==
  alert`.

### Atacatorul (`lab/attacker.py`)

Un generator de trafic de test: joacă rolul dispozitivului necinstit din celulă, doar pe
PLC-urile simulate din lab. Face scanare, scriere Modbus, scriere S7, stop S7. Scrie câte o
linie JSON pe pas, cu timpul și cu ce a ieșit, ca `measure` să poată lega alertele de pași.

- **Greșeală:** prima versiune avea pachetele S7 scrise de mână, cu lungimea greșită. Testul a
  observat, iar eu am slăbit testul în loc să verific. În jurnalul PLC-ului se vedea că nu s-a
  scris nimic pe S7: alerta era bună, atacul nu. **Reparat:** atacatorul folosește codul de
  protocol al tabletei (`lab/tablet.py`), citește valoarea înapoi și spune „written” doar dacă
  s-a schimbat. Stop-ul e refuzat de PLC-ul simulat, și scrie și asta.

### Corelatorul (`ids/correlate.py`) — partea cu adevărat utilă

Suricata vede fire, nu oameni. Spune „s-a scris pe acest PLC”, dar nu dacă cineva avea voie.
Jurnalul PDP știe fix asta. Corelatorul le pune cap la cap:

- sursa nu e PEP-ul celulei → mereu incident (nu există sesiune posibilă fără PEP);
- sursa e PEP-ul + e o scriere → incident doar dacă PDP **nu** are o sesiune de scriere aprobată
  pentru acel PLC în acel moment.

- **Fundătură:** „unable to open database file”. Baza PDP e WAL pe un mount read-only, iar
  cititul WAL vrea să scrie `-shm`. **Soluția:** `snapshot()` — copiez `db` + `-wal` + `-shm`
  într-un temp și deschid cu `PRAGMA query_only=1`. PDP-ul viu rămâne neatins.
- **Fundătură înrudită:** backup-ul bazei PDP pica fiindcă containerul PDP e `read_only` și n-are
  `/tmp` scriibil. **Soluția:** backup în `/var/lib/zt-ot` (singurul volum scriibil), apoi
  `docker compose cp` afară și șters.

### Măsurarea (`ids/measure.py`) — trei buguri care mi-au dat rate false

Prima rulare pe cell-1 + cell-2 dădea doar ~33% detecție. Nu era problemă de detecție, ci de
măsurare. Pe rând:

1. **Atacatorul pe rețeaua greșită.** Lansam atacul mereu pe rețeaua cell-1, deci atacul „pe
   cell-2” nu ajungea nicăieri — 6 pași fără trafic. **Fix:** `docker run --network
   zt-ot_<celulă>` cu imaginea lab, nu serviciul fix din compose.
2. **Timpul raportat după acțiune.** Atacatorul raporta timpul *după* ce termina scrierea, dar
   Suricata marchează alerta când vede pachetul — adică puțin *înainte*. Delta ieșea negativă și
   măsurarea respingea alerta. Scanările raportau timpul la început, de-aia doar ele se
   potriveau. **Fix:** atacatorul marchează timpul la *începutul* fiecărei acțiuni; măsurarea
   tolera la început și −2 s; nu mai e nevoie și nu mai tolerează.
3. **Scanarea rate-limited.** Regula 3100001 dă o alertă la 10 s per sursă (corect!), deci
   scanările pe al treilea, al patrulea PLC nu produceau alerte noi. Numărând „un pas de scanare
   per PLC”, ieșeau rateuri. **Fix:** atacatorul raportează recon-ul ca *un* eveniment per
   celulă (așa îl vede și un IDS), iar măsurarea leagă scanarea de orice alertă de recon din
   fereastră.

### Ce am raportat greșit prima dată

Când am început faza 9 am recitit cifrele fazei 8 și le-am verificat. Mai multe nu țineau. Le las
aici, fiindcă au fost spuse ca rezultate:

| Ce am spus | Ce era de fapt | Ce am făcut |
|---|---|---|
| „0 alarme false, cu trafic legitim” | Nu era trafic legitim. Comanda care ținea sesiunea deschisă nu pornise (tableta are discul read-only, iar eroarea era ascunsă). | `ids.measure` numără din jurnalul PLC-urilor cât s-a lucrat. Fără lucru spune „nu știu”, nu „zero”. Am remăsurat cu doi operatori care lucrează. |
| Regula are 100% și 0 fals pozitive, față de model | Fluxurile erau etichetate „legitime” exact după ce verifică regula. Iese 100% din definiție. | Rândul regulii a dispărut din comparație. |
| Modelul cu sursă are tot 88,9% | Eroare de scalare: o coloană constantă la antrenare nu conta aproape deloc. | Scalare corectată. |
| Modelul ratează 64 de scrieri S7, identice bit cu bit cu o citire a PEP-ului | Erau 32 de scrieri și 32 de stop-uri, cu pachete greșite și cu alt număr de octeți decât citirile. | Refăcut cu pachete corecte. |
| Puține fluxuri, fiindcă PEP-ul reutilizează conexiunea | Nu o reutilizează. Suricata scrie un flux la vreun minut după ce s-a închis. | Aștept peste 65 s înainte să analizez. |
| `midstream` e pornit fiindcă se pierd handshake-uri | Nu se pierdea nimic, erau timpii greșiți. | L-am testat separat, vezi mai jos. |
| Regulile Wazuh sunt gata, „pică la loc” | Nu fuseseră încărcate niciodată într-un Wazuh. | Le-am rulat. Nu mergeau, vezi mai jos. |

Pe lângă asta, serviciul `correlator` nu mai pornea deloc după ce îi luasem drepturile (nu putea
citi baza PDP). Acum rulează ca utilizatorul PDP-ului și nu are rețea, că nu-i trebuie.

**Lecția:** un rezultat perfect e primul care trebuie verificat. Și „n-a apărut nicio eroare” nu
înseamnă că s-a și întâmplat ceva.

### Remăsurat

Doi operatori (S7 în cell-1 cu scrieri aprobate, Modbus în cell-3) lucrează, atacatorul lovește
în cell-1 și cell-2. **8 din 8** pași detectați în trei rulări, median 1,1–1,4 ms, cel mult
22,5 ms. **Nicio alarmă falsă în 60 de secunde**, în care PLC-urile au văzut 29 de conexiuni și 3
scrieri aprobate. E un minut de fabrică jucată de un script, nu o lună într-una reală.

**`stream.midstream`**, verificat cu și fără: o conexiune deschisă înainte de pornirea senzorului,
apoi o scriere pe ea. Fără opțiune nu se vede nimic. Cu ea se vede, dar numai după încă o cerere cu
răspuns; o scriere imediată scapă.

**Un accident util:** într-o probă PEP-ul era oprit și Docker i-a dat atacatorului chiar adresa
PEP-ului. Regula „nu vine de la PEP” a tăcut, fiindcă se uită la adresă. Corelatorul a prins
totuși cele trei scrieri: PDP-ul nu avea nicio sesiune pentru ele. Citirile ar fi trecut
nevăzute. Am trecut-o la limite în `DETECTION.md`.

### Reguli vs. model (`ids/compare.py`)

Cerința: întâi reguli, model doar dacă le bate măsurabil. Modelul învață cum arată fluxurile
PEP-ului și consideră atac tot ce e departe de ele. Pe date corecte (54 de fluxuri legitime, 111
ale atacatorului) prinde tot ce prind și regulile, plus o alarmă falsă din 27. Nu le bate, deci
rămân regulile.

Modelul are și viața ușoară: atacatorul stă conectat câteva milisecunde, PEP-ul câteva secunde.
Unul care imită PEP-ul ar trece de model. Un model ar merita acolo unde nu poți scrie regula:
derivă lentă, ore ciudate, o valoare permisă dar greșită.

### Wazuh (SIEM)

Adună alertele Suricata și incidentele corelatorului, le dă niveluri și le ține într-un loc.

- **De ce doar managerul:** indexer-ul și dashboard-ul vor 8 GB, mașina nu-i are. Managerul singur
  ia cam 300 MB. Dashboard-ul nu l-am încercat.
- **Fundătură 1:** managerul nu pornea. Montam `local_rules.xml` direct în `/var/ossec/etc`, iar
  imaginea, văzând că folderul nu e gol, nu-și mai instala configurația. **Soluția:** montez în
  `/wazuh-config-mount`, de unde o copiază singură.
- **Fundătură 2:** tot nu pornea, `Remoted connection is not configured`. Managerul vrea o secțiune
  `<remote>` chiar dacă nu are agenți. O are acum, doar pe 127.0.0.1.
- **Fundătură 3:** Wazuh are deja o regulă proprie pentru alertele Suricata (86601), care le ia
  prima. **Soluția:** regulile mele atârnă de ea (`if_sid`).
- **Fundătură 4:** `Too many fields for JSON decoder`, de la statisticile Suricata din același
  fișier. **Soluția:** trec mai departe doar alertele.
- **Fundătură 5:** fiecare rulare a corelatorului raporta din nou toate incidentele vechi, deci
  Wazuh le vedea de mai multe ori. **Soluția:** scrie doar ce nu e deja în fișier. Reparația
  părea că nu merge: imaginea containerului era construită înaintea ei.

La final, un atac în cell-1 dă 5 alerte de la Suricata și 5 incidente, fiecare o singură dată.

### Teste (`tests/test_detection.py`)

Fără lab viu: regulile, atacatorul contra PLC-ului simulat (scrierea chiar schimbă memoria), toate
ramurile corelatorului, potrivirea alertelor cu pașii, faptul că liniștea nu e raportată ca „zero
alarme false”, și modelul.

- **Fundătură:** `datetime.fromtimestamp(...).astimezone()` arunca `OSError [Errno 22]` pe
  Windows la timestamp-uri mici. **Fix:** construiesc timpul direct pe UTC.

### Fișiere adăugate în faza 8

`ids/suricata/zt-ot.rules`, `ids/suricata/vars.yaml`, `ids/correlate.py`, `ids/measure.py`,
`ids/compare.py`, `ids/wazuh/*`, `lab/attacker.py`, `tests/test_detection.py`, `docs/DETECTION.md`,
plus serviciile `suricata`/`attacker`/`correlator` în `docker-compose.yml` (profile `ids` și
`attack`).

---

## Faza 9 — Post-quantum

### Ideea

Cineva poate înregistra azi o conexiune criptată și o poate deschide peste ani, când va exista un
calculator cuantic care sparge X25519. Contra acestui lucru ajută doar schimbarea acordului de
chei, și doar dacă o faci *înainte* să fie înregistrat traficul. De-aia am început cu acordul de
chei și nu cu certificatele: o semnătură se verifică pe loc, deci cu o înregistrare veche nu ai ce
falsifica.

### Decizii

- **Hibrid (X25519 + ML-KEM-768), nu doar ML-KEM.** ML-KEM e nou. Dacă se găsește o greșeală în
  el, rămâi cu X25519, adică exact cât aveai.
- **Doar hibrid, fără variantă veche.** Dacă serverul ar accepta și X25519, un client vechi ar
  merge mai departe neprotejat și nu ar observa nimeni. Se poate relaxa din `ZT_TLS_GROUPS`.
- **Nicio bibliotecă criptografică nouă.** OpenSSL 3.5 are deja ML-KEM. A trebuit doar schimbată
  imaginea de bază, din Debian 12 (OpenSSL 3.0) în Debian 13.
- **Cheie pre-partajată în WireGuard.** Comenzile S7/Modbus nu trec prin TLS, ci doar prin tunel,
  iar WireGuard știe numai X25519. Dacă schimbam doar TLS-ul, exact comenzile către PLC rămâneau
  descoperite. O cheie pe care o au deja ambele capete rezolvă asta.

### Ce nu a mers prima dată

- **Python 3.12 nu are nicio funcție pentru alegerea grupului de chei.** **Soluția:** un fișier de
  configurare OpenSSL (`tls/openssl.cnf`), valabil pentru tot procesul.
- **OpenSSL tace când configurația e greșită.** Dacă fișierul lipsește sau numele e scris greșit,
  merge mai departe cu ce știe el, iar tu crezi că ești protejat. **Soluția:** la pornire, PDP și
  PEP își construiesc singuri primul mesaj TLS, citesc din el ce oferă de fapt și refuză să
  pornească dacă nu e ce s-a cerut.
- **Prima măsurătoare în containerul PDP a picat** (nu are unde scrie fișiere temporare), iar cea
  din PEP nu avea voie să citească certificatul. **Soluția:** imaginea de lab pentru prima,
  utilizatorul `ztpep` pentru a doua. Nu am slăbit niciun drept.
- **Edge pornit fără fereastră nu a răspuns.** Am verificat altfel: browserul din aplicație (tot
  Chromium) a ajuns până la avertismentul de certificat. În TLS 1.3 certificatul vine abia după
  acordul de chei, deci acordul hibrid a mers. Firefox nu l-am încercat eu.

### Măsurat

500 de conexiuni pentru fiecare variantă, pe rând, de trei ori, totul pe aceeași mașină:

| | X25519 | Hibrid | Diferență |
|---|---|---|---|
| PEP → PDP, median | 1,7–1,8 ms | 2,0–2,1 ms | +0,2–0,3 ms |
| Tabletă → PEP, prin tunel, median | 1,7–1,8 ms | 2,0–2,1 ms | +0,3 ms |
| Octeți trimiși de client (PEP → PDP) | 1115 | 2293 | +1178 |
| Octeți trimiși de server (PEP → PDP) | 1353 | 2431 | +1078 |

Se plătește o dată, la deschiderea conexiunii. Traficul S7/Modbus nu e atins. Nu am măsurat pe o
rețea mobilă slabă și nici pe procesorul unei tablete reale.

### Ce rămâne

Certificatele sunt tot clasice (ECDSA P-256), iar între PEP și PLC tot nu e criptare, că PLC-urile
nu știu. Prima se poate schimba când vor accepta browserele semnături ML-DSA.

### Fișiere adăugate în faza 9

`tls/` (configurația, verificarea de la pornire, măsurătoarea), `tests/test_tls_groups.py`,
`docs/POST-QUANTUM.md`. Schimbate: cele trei `Dockerfile`, `pdp/main.py`, `pdp/deps.py`,
`pep/agent.py`, `lab/setup.py`, `pep/wg0.conf.example`, `docker-compose.yml`.
---

## Faza 10 — Energie

### Ideea

Proiectul avea ca exemplu o fabrică: prese, paletizator, linie de umplere. L-am mutat în energia
electrică. Nu e doar o schimbare de nume. Într-o stație electrică protocolul obișnuit între
dispecerat și echipament e **IEC 60870-5-104**, iar sistemul nu îl știa. Fără el, „pentru energie”
ar fi fost o etichetă.

Laboratorul are acum trei locuri: o stație 110/20 kV, o hidrocentrală și un parc solar cu baterie.

| Înainte | Acum |
|---|---|
| celulă, `cell-1`, `pep-cell-1`, `tab-c1-01` | stație, `station-1`, `pep-station-1`, `tab-s1-01` |
| `plc-c1-press` (S7) | `rtu-s1-feeder`, RTU pe o linie de 20 kV (IEC 104) |
| controlerul de siguranță | `relay-s1-trafo`, releul de protecție al trafo-ului (IEC 104) |
| `assigned_cell`, `wrong_cell`; la fel în setarea pentru modul de monitorizare | `assigned_station`, `wrong_station`, `ZT_MONITOR_STATIONS` |
| etichete `production`, `safety`, `utility` | `primary`, `protection`, `auxiliary` |

Fazele 8 și 9 de mai sus au rămas cu numele vechi, că atunci așa era.

### Decizii

- **IEC 104, nu IEC 61850.** 104 merge peste TCP, deci un proxy îl poate opri. GOOSE merge direct
  pe Ethernet, în interiorul stației, și nu trece prin niciun proxy. Aș fi putut scrie „suportă
  IEC 61850”, dar ar fi fost fals. E trecut la limite.
- **Modbus și S7 rămân.** Invertoarele și bateriile vorbesc Modbus, iar automatizările de
  hidrocentrală sunt des Siemens. Trei protocoale arată și că PEP-ul nu depinde de unul singur.
- **Ce nu recunosc sigur e „program”.** La 104 citirile sunt puține și clare (interogare,
  contoare, test), comenzile la fel (tipurile 45–51 și 58–64). Restul, adică ceas, repornire,
  parametri, fișiere, cere dreptul cel mai mare. Verific și lungimea exactă, ca o comandă să nu se
  poată deghiza în citire.
- **O confirmare nu e o comandă, dar arată a 104.** Mesajele scurte de confirmare și test trec în
  orice sesiune. Altfel conexiunea ar cădea singură.
- **Întrerupătorul se deschide în doi pași**, selectare și execuție, ca în realitate. RTU-ul simulat
  refuză o execuție fără selectare și o selectare mai veche de 10 secunde.
- **Conexiunea 104 nu se reia.** Ambele capete numără mesajele de la început, deci după o cădere PEP-ul
  deschide una nouă. La Modbus o poate păstra.
- **Baza de date veche nu e acceptată.** Am schimbat ce valori sunt permise, așa că versiunea a
  crescut de la 1 la 2, iar PDP-ul refuză să pornească pe una veche, în loc să ghicească.

### Verificat cu altceva decât codul meu

Tableta, filtrul și RTU-ul simulat sunt toate scrise de aceeași mână. Dacă am înțeles greșit
standardul, se înțeleg perfect între ele și nu află nimeni. De-aia testele folosesc și `c104`, o
bibliotecă independentă construită peste lib60870: centrul ei comandă RTU-ul meu, tableta mea
comandă RTU-ul ei, iar între două capete `c104` filtrul lasă citirea și oprește comanda.

Tot nu e un echipament real. Pe acela nu l-am avut.

### Ce nu a mers prima dată

- **Backup-ul a eșuat și redenumirea a pornit oricum.** `tar` nu a înțeles calea `C:/…`, iar
  comenzile nu erau legate între ele, deci a doua a rulat fără plasă. **Soluția:** am refăcut
  versiunea veche cu un script invers și am verificat-o față de imaginile Docker și cu toate testele
  vechi. **De ținut minte:** pasul care strică se leagă cu `&&` de backup.
- **Alertele pentru întrerupător veneau cu 43 ms întârziere**, față de 1–2 ms la celelalte. Nu era
  Suricata: tableta trimitea o confirmare mică între selectare și execuție, iar sistemul de operare
  aștepta înainte să trimită următorul pachet mic. **Soluția:** fiecare cerere confirmă oricum
  răspunsurile dinainte, așa că am scos mesajul în plus.
- **O comandă tăiată în două pachete trecea neobservată.** Am găsit-o din întâmplare: voiam doar să
  scap de o alertă dublă și m-am întrebat ce pierd. Am construit trafic cu cereri tăiate, lipite și
  trimise octet cu octet. Regulile se uitau la începutul fiecărui pachet și nu vedeau niciuna. Gaura
  era acolo din faza 8, și la Modbus, și la S7.
  - **Fundătură:** reguli pe conexiunea reasamblată. Prind tot, dar strigă o singură dată pe
    conexiune: din cinci comenzi, o alertă. Restul ar fi trecut în tăcere.
  - **Soluția:** două feluri de reguli. Unele se uită la pachete și numără fiecare comandă, altele la
    conexiune și vorbesc doar dacă primele au tăcut. Pentru Modbus, Suricata are cititorul ei, care
    face ambele. Atacatorul are acum `--pieces`, ca să se vadă și în lab, nu doar pe trafic făcut de
    mână.

- **Wazuh pierdea primele incidente.** Dacă fișierul corelatorului nu exista când pornea Wazuh, tot ce
  scria prima rulare era considerat vechi și nu ajungea niciodată. În faza 8 nu am văzut asta, pentru
  că fișierul rămăsese de la încercări.
  - **Fundătură:** opțiunea `only-future-events` pusă pe `no`. Pare făcută exact pentru asta, dar tot
    0 din 62 au ajuns.
  - **Soluția:** corelatorul rulează o dată înainte de Wazuh și creează fișierul. Pașii din
    `ids/wazuh/README.md` sunt acum în ordinea asta: 6 incidente noi, 6 ajunse.

### Măsurat

| | Cereri întregi (3 rulări) | Cereri tăiate în două (2 rulări) |
|---|---|---|
| Pași ai atacatorului prinși | 8 din 8, de fiecare dată | 8 din 8, de fiecare dată |
| Timp până la alertă, median | 1,4–1,5 ms | 81–82 ms |
| Alarme false în 60 s de lucru normal | 0 | nu am măsurat separat |

În minutul de lucru normal au fost 30 de conexiuni și 4 manevre de întrerupător, toate găsite de
corelator ca aprobate. Timpul mai mare la cererile tăiate vine mai ales de la atacator, care așteaptă
20 ms după fiecare jumătate.

Modelul statistic a ieșit iar mai slab decât regulile, și în plus e instabil: o dată a ratat 15 din 18
conversații fără nicio alarmă falsă, altă dată le-a prins pe toate, cu 2 alarme false din 19.

### Ce rămâne

- O sesiune de comandă e pentru tot RTU-ul: cine are voie pe un întrerupător are voie pe toate de
  acolo. Iar cel care aprobă nu vede ce valoare se scrie. Asta e următorul pas care merită făcut.
- Traficul permanent dispecerat–RTU nu trece prin sistem, fiindcă o sesiune cere un om.
- GOOSE și IEC 61850 MMS nu sunt acoperite.

### Fișiere adăugate în faza 10

`tests/test_iec104_interop.py`, `.github/workflows/tests.yml` (testele, la fiecare push, când va
exista repo-ul). Schimbate mult: `pep/protocols.py`, `lab/plc.py`, `lab/tablet.py`,
`lab/attacker.py`, `ids/suricata/zt-ot.rules`, `pdp/models.py`, `pdp/seed/`. Redenumirea a atins
aproape toate celelalte fișiere.

---

## README și demo

### Decizii

- **README-ul arată întâi ce face, apoi cum e construit.** Cine deschide pagina vede în câteva secunde
  o comandă oprită, o aprobare și un întrerupător deschis. Tot textul din terminal e copiat dintr-o
  rulare reală, iar captura e pagina reală de aprobare.
- **Limitele sunt pe prima pagină**, nu ascunse în documente: totul e simulat, un dispozitiv deja aflat
  în stație nu poate fi oprit, iar aprobarea e pentru sesiune, nu pentru o comandă anume.
- **În demo atacatorul reușește.** Închide la loc întrerupătorul pe care operatorul tocmai l-a deschis cu
  aprobare. Puteam alege un atac care eșuează, dar ar fi arătat o protecție pe care sistemul nu o are.

### Ce nu a mers prima dată

- **Demo-ul s-a oprit la `outside_window`.** L-am încercat într-o duminică, iar politica de comandă merge
  doar de luni până vineri. **Soluția:** pasul e scris acum și în `DEMO.md`, și în `ARCHITECTURE.md`, că
  oricine încearcă proiectul în weekend ar fi pățit la fel.
- **`session_exists` la a doua încercare**, din cauza unei sesiuni rămase deschisă. **Soluția:** fiecare
  dublă începe cu închiderea sesiunii vechi, iar la final e un tabel cu ce înseamnă fiecare refuz.

- **Un test pica uneori, dar numai pe GitHub.** Cel în care biblioteca `c104` vorbește prin filtru. Puteam
  mări timpul de așteptare și ar fi picat mai departe. L-am repetat de 462 de ori cu un ceas pe fiecare
  mesaj: de 8 ori biblioteca se conecta și nu mai trimitea nimic, deci filtrul nu avea nicio vină.
  **Soluția:** testul pornește el dialogul, în loc s-o lase pe ea. Apoi 1004 reușite din 1004.

Scenariul din `DEMO.md` a fost verificat cu un script care ia comenzile din document și compară
răspunsul cu ce scrie în tabel: 10 pași din 10.
