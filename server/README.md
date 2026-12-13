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
openssl rand -base64 18   # una password per WEB_PASS
nano .env                 # imposta RELAY_KEY, WEB_USER e WEB_PASS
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

Il reverse proxy deve passare al server due intestazioni (Caddy e Traefik lo fanno già):

- **`Host` originale**: il pulsante accetta solo le richieste che arrivano dalla pagina stessa
  (controllo CSRF, `Origin` confrontato con `Host`). Se il proxy sostituisce `Host` con
  `127.0.0.1:8080`, ogni pressione del pulsante viene rifiutata con *Richiesta non permessa*.
- **`X-Forwarded-For`**: serve al blocco dei tentativi di password per riconoscere l'IP di chi
  si collega. Senza, tutti risultano con l'IP del proxy.

Con nginx:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

## 4. Porta 8081 dietro Caddy (consigliato)

Il server chiude le connessioni ferme da più di 10 secondi e ne accetta al massimo 16 insieme.
Chi però invia un byte ogni pochi secondi (*slowloris*) riesce comunque a tenerle occupate e a
non far passare l'Arduino. Caddy ha invece un tempo massimo per l'intera richiesta: facendo
passare da Caddy anche la 8081, il container non è più esposto direttamente.

1. In `docker-compose.yml` pubblica la porta dell'Arduino solo sul server stesso:

   ```yaml
   - "127.0.0.1:8082:8081"
   ```

2. Nel `Caddyfile` (le opzioni globali tra graffe vanno all'inizio del file; se c'è già un
   blocco globale, aggiungi lì la parte `servers`):

   ```
   {
       servers :8081 {
           timeouts {
               read_header 5s
               read_body 5s
               write 10s
               idle 10s
           }
       }
   }

   http://:8081 {
       reverse_proxy 127.0.0.1:8082
   }
   ```

   `http://` è voluto: l'Arduino non supporta HTTPS. Se Caddy gira in Docker, pubblica la porta
   8081 sul container di Caddy, togli la riga della 8081 dal `docker-compose.yml` del relay e
   usa `reverse_proxy relay-monitor:8081` (i due container nella stessa rete).

3. `docker compose up -d` e ricarica Caddy, poi prova con `prova_relay.py` (sezione 6).
   Sull'Arduino non cambia niente: indirizzo e porta restano gli stessi.

Poi apri `https://relay.tuodominio.it` e accedi con `WEB_USER` / `WEB_PASS`.

## 5. Configurazione dell'Arduino

Nella cartella `arduino/relay_wol_remote/` copia `config.example.h` in `config.h` e imposta:

```cpp
const char SERVER_HOST[] = "relay.tuodominio.it";   // o l'IP pubblico del server
const uint16_t SERVER_PORT = 8081;
const char RELAY_KEY[] PROGMEM = "...";             // uguale a RELAY_KEY nel file .env
```

## 6. Prova senza Arduino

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
  Se il PC è in sospensione potrebbe risultare acceso: molte schede di rete rispondono
  all'ARP al posto del PC sospeso (*ARP offload*).
- **Pulsante "Accendi il PC":** mette in coda il comando, che l'Arduino ritira al contatto
  successivo (entro circa 5 secondi). Se il relay non lo ritira entro 60 secondi la richiesta
  scade. Il pulsante si disattiva quando c'è già una richiesta in attesa. Se il PC risulta
  acceso diventa grigio, con la scritta *Il PC risulta acceso · Invia comunque*, ma resta
  usabile: serve a svegliare il PC dalla sospensione. Rifiuta le richieste che arrivano da
  altri siti (CSRF). Al massimo una pressione ogni 30 secondi.
- **Password sbagliate:** dopo 5 tentativi sbagliati in 10 minuti, lo stesso IP viene bloccato
  per 15 minuti (risposta `429`) e tra gli eventi compare *Bloccato un IP dopo troppe password
  sbagliate*.
- Accensioni inviate, da quanto è acceso il relay, riavvii della rete, contatti falliti,
  **firme non valide** (richieste con la firma sbagliata: se il numero cresce, qualcuno sta
  provando a parlare con il server senza la chiave) e gli ultimi eventi.

C'è anche `GET /api/state` (stessa password) che restituisce lo stato in JSON.
