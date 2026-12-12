# Relay WoL

Accendere il PC di casa da fuori, anche quando il router non riesce a inoltrare il
Wake on LAN da internet.

Molti router di casa (per esempio i modem forniti dagli operatori) inoltrano il magic
packet al PC solo per poco tempo dopo lo spegnimento: quando il PC è spento da un po',
il router "dimentica" a quale scheda di rete corrisponde il suo IP (voce ARP scaduta) e il
pacchetto si perde. Non si può inoltrare verso l'indirizzo di broadcast e non c'è un ARP statico.

**La soluzione:** un Arduino sempre acceso dentro la rete di casa riceve il magic packet
dal router e lo ritrasmette in broadcast, come farebbe il telefono collegato al Wi-Fi di casa.

```
telefono (4G) ──> DDNS ──> router (inoltro UDP 9) ──> Arduino + W5500 ──> broadcast ──> PC
                                                          │
                                                          └──> stato via HTTP ──> server ──> pagina web
```

## Funzioni

- **Relay Wake on LAN** con controllo del MAC del PC e **password SecureOn**.
- **Limite**: al massimo un'accensione ogni 30 secondi; le copie che l'app invia per ogni
  tocco vengono ignorate in silenzio.
- **Stato del PC**: ogni 30 secondi l'Arduino controlla se il PC è acceso (richiesta ARP,
  a cui Windows risponde anche con il firewall attivo).
- **Monitoraggio remoto**: ogni minuto l'Arduino invia lo stato a un piccolo server in Docker,
  che lo mostra in una pagina web protetta da password.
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
   password SecureOn, indirizzo del server e token.
4. Carica `relay_wol_remote.ino` (librerie: Ethernet e LiquidCrystal, incluse nell'IDE Arduino).

### 3. Router

- **DHCP statico**: associa il MAC dell'Arduino a un IP fisso.
- **Inoltro porta**: UDP 9 (o una porta esterna a scelta, tradotta verso la 9) → IP dell'Arduino.
- **DDNS** (es. DuckDNS) se l'IP pubblico è dinamico.

### 4. App sul telefono

Nell'app Wake On Lan (Android) crea un profilo con: MAC del PC, indirizzo = nome DDNS,
porta 9, **Password SecureOn** uguale a quella di `config.h`.

### 5. Server di monitoraggio (facoltativo)

Vedi [`server/README.md`](server/README.md).

## Display e LED

Prima riga: IP dell'Arduino. Seconda riga, a rotazione ogni 3 secondi:
`In ascolto :9` / `WoL #N 5m fa`, `PC: acceso/spento`, `Server: OK/errore`.

| LED | Significato |
|---|---|
| 3 lampeggi | accensione inviata al PC |
| 1 lampo breve | pacchetto scartato (non valido, password errata, troppo presto) |
| lampo brevissimo ogni minuto | stato inviato al server |
| lampeggio lento | rete assente o cavo scollegato |

## Sicurezza

- Da internet si raggiunge solo la porta UDP inoltrata all'Arduino: nel caso peggiore qualcuno
  potrebbe solo accendere il PC, e serve comunque MAC e password.
- La password SecureOn viaggia in chiaro: protegge dai tentativi casuali, non da chi intercetta
  il traffico.
- La pagina di stato va pubblicata solo dietro HTTPS; la porta dell'Arduino verso il server
  accetta solo dati con il token giusto e non permette di comandare niente.
- `config.h` e `server/.env` sono esclusi da git.

## Problemi noti

- **Shield W5100 economici**: possono arrivare difettosi (il chip legge sempre `0x00`).
  `arduino/test/test_pin_spi` aiuta a capire se il problema è l'Arduino o lo shield.
- **Connessione instabile** con il modulo a cavetti: di solito è l'alimentazione. Collega 5V e
  GND del modulo vicino a quelli dell'Arduino e usa un caricatore da almeno 1 A.
- **PC sempre "acceso"**: i chip WIZnet saltano la richiesta ARP se la destinazione è la stessa
  dell'invio precedente. Lo sketch, prima di ogni controllo, invia un byte in broadcast (porta 9999)
  così la richiesta ARP verso il PC viene ripetuta davvero.

## Crediti

Progetto realizzato con l'aiuto di [Claude](https://claude.ai), l'assistente AI di Anthropic: progettazione del circuito, sketch Arduino, server di monitoraggio e documentazione.

## Licenza

Rilasciato con licenza MIT: vedi [`LICENSE`](LICENSE).
