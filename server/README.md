# Server di controllo

Piccolo servizio a cui il relay Wake on LAN (Arduino Uno + W5500) chiede ogni 5 secondi se deve
accendere il PC, inviando intanto il suo stato. La pagina web mostra lo stato e ha il pulsante
**Accendi il PC**.

- **Porta 8081 (HTTP, `/api/poll`):** il canale con l'Arduino. L'Arduino Uno non supporta HTTPS,
  quindi questa porta usa HTTP semplice, ma ogni messaggio è firmato con HMAC-SHA256 e la chiave
  `RELAY_KEY`, con un nonce usa e getta contro il riuso dei messaggi intercettati (vedi la
  sezione *Sicurezza* del README principale).
- **Porta 8080 (pagina web):** protetta da utente e password. Va pubblicata dietro un
  reverse proxy con HTTPS, così la password non viaggia in chiaro.

## 1. Avvio

```bash
cp .env.example .env
openssl rand -hex 32      # copia il risultato in RELAY_KEY (e poi in config.h dell'Arduino)
nano .env                 # imposta RELAY_KEY e WEB_PASS
mkdir -p data && sudo chown 1000:1000 data
docker compose up -d --build
docker compose logs -f    # deve comparire "Canale con l'Arduino sulla porta 8081..."
```

Lo stato viene salvato in `./data/state.json`, quindi sopravvive ai riavvii del container.

## 2. Firewall del server

Apri la porta **8081/TCP** in ingresso (firewall del VPS e, se c'è, quello del provider).
Esempio con ufw:

```bash
sudo ufw allow 8081/tcp
```

La porta 8080 non va aperta: ci arriva il reverse proxy dal server stesso.

## 3. Pagina web con HTTPS

Con **Caddy** (certificato HTTPS automatico), aggiungi al `Caddyfile`:

```
relay.tuodominio.it {
    reverse_proxy 127.0.0.1:8080
}
```

Con **nginx** o **Traefik** il principio è lo stesso: inoltra il dominio a `127.0.0.1:8080`.
Se usi un reverse proxy in Docker, mettilo nella stessa rete del container e punta a
`relay-monitor:8080`.

Poi apri `https://relay.tuodominio.it` e accedi con `WEB_USER` / `WEB_PASS`.

## 4. Configurazione dell'Arduino

Nella cartella `arduino/relay_wol_remote/` copia `config.example.h` in `config.h` e imposta:

```cpp
const char SERVER_HOST[] = "relay.tuodominio.it";   // o l'IP pubblico del server
const uint16_t SERVER_PORT = 8081;
const char RELAY_KEY[] PROGMEM = "...";             // uguale a RELAY_KEY nel file .env
```

## 5. Prova senza Arduino

Dal tuo computer, con Python 3, simula l'Arduino:

```bash
python3 prova_relay.py http://IP-DEL-SERVER:8081 LA-TUA-CHIAVE
```

Deve stampare `Contatto 1: accettato=0` (il nonce "0" del primo contatto viene sempre rifiutato,
come all'avvio dell'Arduino), poi `Contatto 2: accettato=1` e `OK`. Con una chiave sbagliata
il server risponde `403`.

## Cosa mostra la pagina

- **Relay:** Online se ha contattato il server negli ultimi 30 secondi (`OFFLINE_AFTER`).
- **PC:** acceso o spento, secondo l'ultimo controllo dell'Arduino (ogni 30 secondi).
  Se il PC è in sospensione potrebbe risultare acceso.
- **Pulsante "Accendi il PC":** mette in coda il comando, che l'Arduino ritira al contatto
  successivo (entro circa 5 secondi). Se il relay non lo ritira entro 60 secondi la richiesta
  scade. Il pulsante si disattiva quando il PC è già acceso o c'è una richiesta in attesa, e
  rifiuta le richieste che arrivano da altri siti (CSRF). Al massimo una pressione ogni 30 secondi.
- Accensioni inviate, da quanto è acceso il relay, riavvii della rete, contatti falliti,
  **firme non valide** (richieste con la firma sbagliata: se il numero cresce, qualcuno sta
  provando a parlare con il server senza la chiave) e gli ultimi eventi.

C'è anche `GET /api/state` (stessa password) che restituisce lo stato in JSON.

## Aggiornamento dalla versione precedente

La versione precedente riceveva lo stato su `/api/status` con un token in chiaro, e l'accensione
passava dall'inoltro della porta UDP 9 sul router di casa. Per aggiornare:

1. Nel file `.env` sostituisci `RELAY_TOKEN` con `RELAY_KEY` (`openssl rand -hex 32`) e togli
   `WOL_HOST`, `WOL_PORT`, `PC_MAC` e `WOL_PASSWORD`, che non servono più. Porta `OFFLINE_AFTER`
   a `30`.
2. `docker compose up -d --build`.
3. Carica sull'Arduino il nuovo sketch, con la stessa chiave in `config.h`.
4. Sul router di casa togli l'inoltro della porta UDP 9 verso l'Arduino. Il DDNS di casa e
   l'app Wake On Lan del telefono non servono più.
