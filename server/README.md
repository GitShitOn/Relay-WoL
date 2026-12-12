# Server di monitoraggio

Piccolo servizio che riceve lo stato dal relay Wake on LAN (Arduino Uno + W5500)
e lo mostra in una pagina web consultabile da fuori casa.

- **Porta 8081 (HTTP):** riceve i dati dall'Arduino ogni 60 secondi e subito dopo ogni accensione.
  L'Arduino Uno non supporta HTTPS, quindi questa porta usa HTTP semplice. Accetta solo
  richieste con il token giusto e serve solo a *ricevere* lo stato: da qui non si può
  comandare niente.
- **Porta 8080 (pagina web):** protetta da utente e password. Va pubblicata dietro un
  reverse proxy con HTTPS, così la password non viaggia in chiaro.

## 1. Avvio

```bash
cp .env.example .env      # poi modifica RELAY_TOKEN e WEB_PASS
docker compose up -d --build
docker compose logs -f    # deve comparire "Ricezione dati dall'Arduino sulla porta 8081..."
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
const char API_TOKEN[] = "...";                      // uguale a RELAY_TOKEN nel file .env
```

Il token deve contenere solo lettere e numeri (massimo 40 caratteri).

## 5. Prova senza Arduino

Dal tuo PC, simula un invio dell'Arduino:

```bash
curl -i -X POST http://IP-DEL-SERVER:8081/api/status \
  -d "token=IL-TUO-TOKEN&event=boot&uptime=120&wol=0&last_wol=-1&ignored=0&badpw=0&pc=0&ip=192.168.1.18&net_restarts=0&report_fails=0"
```

Deve rispondere `HTTP/1.0 204 No Content`. Con un token sbagliato risponde `403`.
Poi apri la pagina web: il relay deve risultare **Online** e il PC **Spento**.

## Cosa mostra la pagina

- **Relay:** Online se ha inviato dati negli ultimi 3 minuti (`OFFLINE_AFTER`), altrimenti Offline.
- **PC:** acceso o spento, secondo l'ultimo controllo dell'Arduino (ogni 30 secondi).
  Se il PC è in sospensione potrebbe risultare acceso.
- Accensioni inviate, pacchetti scartati, password errate, da quanto è acceso il relay,
  riavvii della rete e gli ultimi eventi (avvio, accensioni, PC acceso/spento).

## Pulsante "Accendi il PC"

Se nel file `.env` imposti `WOL_HOST`, sulla pagina compare il pulsante **Accendi il PC**.
Il server invia il magic packet al router di casa, esattamente come l'app del telefono:
il router lo inoltra all'Arduino, che controlla MAC e password e accende il PC.
Non serve modificare l'Arduino.

```
WOL_HOST=casa.duckdns.org      # il DDNS di casa (lo stesso dell'app), NON quello del server
WOL_PORT=9                     # la porta UDP inoltrata dal router all'Arduino
PC_MAC=00:11:22:33:44:55       # come pcMac in config.h
WOL_PASSWORD=3A:7F:12:C4:9B:E0 # come WOL_PASSWORD in config.h
```

Poi `docker compose up -d` per ricaricare il file. Nei log deve comparire
"Pulsante di accensione attivo".

- Il pulsante si disattiva quando il PC risulta già acceso.
- Al massimo un'accensione ogni 30 secondi; ogni richiesta finisce negli eventi recenti.
- Il pulsante funziona solo dalla pagina stessa: le richieste che arrivano da altri siti
  vengono rifiutate.

C'è anche `GET /api/state` (stessa password) che restituisce lo stato in JSON.
