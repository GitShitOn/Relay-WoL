# Relay WoL

Accendere il PC di casa da fuori, anche quando il router non riesce a inoltrare il
Wake on LAN da internet.

Molti router di casa (per esempio i modem forniti dagli operatori) inoltrano il magic
packet al PC solo per poco tempo dopo lo spegnimento: quando il PC è spento da un po',
il router "dimentica" a quale scheda di rete corrisponde il suo IP (voce ARP scaduta) e il
pacchetto si perde. Non si può inoltrare verso l'indirizzo di broadcast e non c'è un ARP statico.

**La soluzione:** un Arduino sempre acceso dentro la rete di casa chiede ogni pochi secondi
a un piccolo server su internet se deve accendere il PC. Quando premi il pulsante sulla pagina
web del server, l'Arduino ritira il comando e manda il magic packet in broadcast, come farebbe
il telefono collegato al Wi-Fi di casa. È sempre l'Arduino a contattare il server: sul router
di casa non serve aprire nessuna porta.

```
browser (HTTPS + password) ──> server (Docker) <── ogni 5 s: stato + "devo accendere?" ── Arduino + W5500
                                                                                              │
                                                                                   broadcast ─┴─> PC
```

## Funzioni

- **Accensione dal sito**: pulsante "Accendi il PC" sulla pagina web; il comando arriva
  all'Arduino entro circa 5 secondi.
- **Messaggi firmati**: ogni messaggio tra Arduino e server è firmato con HMAC-SHA256 e una
  chiave segreta, con un numero usa e getta contro il riuso dei messaggi intercettati
  (vedi [Sicurezza](#sicurezza)).
- **Nessuna porta aperta a casa**: niente inoltro sul router e niente DDNS di casa.
- **Limite**: al massimo un'accensione ogni 30 secondi.
- **Stato del PC**: ogni 30 secondi l'Arduino controlla se il PC è acceso (richiesta ARP,
  a cui Windows risponde anche con il firewall attivo).
- **Monitoraggio remoto**: la pagina web, protetta da password, mostra lo stato del relay e
  del PC e gli ultimi eventi.
- **Auto-riparazione**: controlla cavo, modulo di rete e indirizzo DHCP e riavvia la rete se
  serve; un watchdog riavvia l'Arduino se si blocca.
- **Display LCD 1602** e **LED** di stato.

## Hardware

| Componente | Note |
|---|---|
| Arduino Uno R3 | anche compatibile (es. Elegoo) |
| Modulo Ethernet W5500 | modulo 2×5 pin con ingresso 5V (regolatore integrato) |
| LCD 1602 | con potenziometro da 10 kΩ per il contrasto |
| LED + 2 resistenze da 220 Ω | una per il LED, una per la retroilluminazione del display |
| Breadboard, cavetti, caricatore USB da almeno 1 A | |

Schema completo dei collegamenti: [`docs/schema-circuito.png`](docs/schema-circuito.png)

![Schema del circuito](docs/schema-circuito.png)

### Collegamenti principali

| Modulo W5500 | Arduino |
|---|---|
| SCLK (pin 2) | D13 |
| SCS (pin 4) | D10 |
| MOSI (pin 6) | D11 |
| MISO (pin 8) | D12 |
| 5V (pin 9) | 5V |
| GND (pin 7) | GND |
| 3.3V (pin 10), NC, INT, RST | **non collegati** |

| LCD 1602 | Arduino |
|---|---|
| VSS, RW, K | GND |
| VDD | 5V |
| V0 | centrale del potenziometro |
| RS / E | D7 / D8 |
| D4 / D5 / D6 / D7 | A0 / A1 / A2 / A3 |
| A (retroilluminazione) | 220 Ω → D9 |

LED: D5 → 220 Ω → gamba lunga; gamba corta → GND.

## Struttura del repository

```
arduino/
  relay_wol_remote/   sketch del relay (config.example.h -> config.h)
  test/test_w5500/    test della comunicazione Arduino <-> W5500 e del cavo di rete
  test/test_pin_spi/  test dei pin D10-D13 e dell'SPI dell'Arduino (senza modulo)
server/               servizio Docker per la pagina di stato (vedi server/README.md)
docs/                 schema del circuito
```

## Installazione

### 1. PC

- BIOS/UEFI: attiva il Wake on LAN (su ASUS "Power On By PCI-E") e disattiva "ErP Ready".
- Windows, scheda di rete: abilita "Wake on Magic Packet" e "Consenti solo a un magic packet
  di riattivare il computer"; sulle schede Realtek abilita anche "Shutdown Wake-On-Lan".
- Disattiva l'avvio rapido di Windows.

### 2. Arduino

1. Monta il circuito.
2. Prova il modulo con `arduino/test/test_w5500`: deve rispondere versione `0x04` e cavo collegato.
3. In `arduino/relay_wol_remote/` copia `config.example.h` in `config.h` e inserisci MAC e IP del PC,
   indirizzo del server e la chiave `RELAY_KEY` (la stessa del file `.env` del server).
4. Carica `relay_wol_remote.ino` (librerie: Ethernet e LiquidCrystal, incluse nell'IDE Arduino;
   la firma HMAC-SHA256 è nei file `hmac_sha256.*` dello sketch, nessuna libreria da installare).

### 3. Router

- **DHCP statico** (consigliato): associa il MAC dell'Arduino a un IP fisso.
- Nessun inoltro di porte e nessun DDNS: è l'Arduino a contattare il server.

### 4. Server

Vedi [`server/README.md`](server/README.md). Il server serve sempre: è da lì che parte l'accensione.

## Display e LED

Prima riga: IP dell'Arduino. Seconda riga, a rotazione ogni 3 secondi:
`Pronto` / `WoL #N 5m fa`, `PC: acceso/spento`, `Server: OK/errore` (`Server: chiave?` se
`RELAY_KEY` non è impostata).

| LED | Significato |
|---|---|
| 3 lampeggi | accensione inviata al PC |
| lampo brevissimo ogni minuto | contatto con il server riuscito |
| lampeggio lento | rete assente o cavo scollegato |

## Sicurezza

L'Arduino Uno non ha abbastanza memoria per HTTPS, quindi il canale con il server usa HTTP
semplice, protetto a livello di applicazione:

- **Firma**: ogni richiesta dell'Arduino e ogni risposta del server portano un HMAC-SHA256
  calcolato con la chiave segreta `RELAY_KEY`, che conoscono solo i due. Senza la chiave
  non si può né accendere il PC né falsare lo stato.
- **Niente riuso delle richieste**: ogni risposta del server contiene un numero usa e getta
  (nonce) che l'Arduino deve inserire nella richiesta successiva. Una richiesta intercettata e
  rimandata ha un nonce già usato e viene rifiutata. Il server controlla anche che il numero
  di messaggio cresca sempre: una richiesta già vista viene scartata senza cambiare il nonce,
  così non fa perdere la sincronia all'Arduino.
- **Niente riuso delle risposte**: la firma di ogni risposta comprende la firma della richiesta
  a cui risponde, che contiene un numero di avvio salvato in EEPROM e un numero di messaggio.
  Una vecchia risposta "accendi" registrata non vale per nessuna richiesta nuova.
- **Cosa non protegge**: i dati non sono cifrati, quindi chi intercetta il traffico può *leggere*
  lo stato (PC acceso o spento, IP locale), ma non modificarlo. Chi blocca il traffico può
  impedire l'accensione, ma non provocarla.
- Sul router di casa non c'è nessuna porta aperta. La pagina web è dietro HTTPS e password, e il
  pulsante rifiuta le richieste che arrivano da altri siti (CSRF). Dopo 5 password sbagliate
  in 10 minuti, l'IP viene bloccato per 15 minuti.
- Il server chiude le connessioni lente e ne accetta un numero limitato alla volta, e le
  richieste con firma sbagliata non scrivono su disco a ogni tentativo. Per proteggere anche
  la porta 8081 dalle connessioni lentissime, falla passare da Caddy (vedi `server/README.md`).
- `config.h` e `server/.env` sono esclusi da git: tieni la chiave solo lì.

## Problemi noti

- **Shield W5100 economici**: possono arrivare difettosi (il chip legge sempre `0x00`).
  `arduino/test/test_pin_spi` aiuta a capire se il problema è l'Arduino o lo shield.
- **Connessione instabile** con il modulo a cavetti: di solito è l'alimentazione. Collega 5V e
  GND del modulo vicino a quelli dell'Arduino e usa un caricatore da almeno 1 A.
- **PC sospeso che risulta "acceso"**: molte schede di rete rispondono all'ARP al posto del PC
  in sospensione. Il pulsante sulla pagina resta comunque usabile (*Invia comunque*).
- **PC sempre "acceso"**: i chip WIZnet saltano la richiesta ARP se la destinazione è la stessa
  dell'invio precedente. Lo sketch, prima di ogni controllo, invia un byte in broadcast (porta 9999)
  così la richiesta ARP verso il PC viene ripetuta davvero.
- **Display con simboli strani** (Ω, ε, righe `≡`) mentre il relay funziona: un disturbo sul
  pin E ha sfasato l'LCD, che lavora a 4 bit. Lo sketch lo reinizializza ogni minuto
  (`LCD_REINIT_MS`), quindi torna a posto da solo; per ridurre i disturbi usa cavetti corti
  e un condensatore da 100 nF (più 10–100 µF) tra 5V e GND vicino al display.

## Crediti

Progetto realizzato con l'aiuto di [Claude](https://claude.ai), l'assistente AI di Anthropic: progettazione del circuito, sketch Arduino, server di monitoraggio e documentazione.

## Licenza

Rilasciato con licenza MIT: vedi [`LICENSE`](LICENSE).
