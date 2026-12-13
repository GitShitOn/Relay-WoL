"""Relay WoL: server di controllo.

L'Arduino contatta questo server ogni pochi secondi (HTTP, porta INGEST_PORT):
invia lo stato e riceve l'eventuale comando di accensione del PC. La pagina web
(porta WEB_PORT, protetta da password) mostra lo stato e ha il pulsante
"Accendi il PC".

Sicurezza del canale con l'Arduino (che non supporta HTTPS):
- ogni richiesta e' firmata con HMAC-SHA256 e la chiave condivisa RELAY_KEY;
- ogni richiesta deve contenere il nonce dato dal server nella risposta
  precedente: una richiesta intercettata non si puo' riusare;
- ogni risposta e' firmata insieme alla firma della richiesta a cui risponde:
  una vecchia risposta (per esempio un vecchio "accendi") non vale per una
  richiesta nuova.

Solo libreria standard di Python: nessuna dipendenza da installare.
"""

import base64
import hashlib
import hmac
import html
import ipaddress
import json
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

RELAY_KEY_HEX = os.environ.get("RELAY_KEY", "").strip()
WEB_USER = os.environ.get("WEB_USER", "")
WEB_PASS = os.environ.get("WEB_PASS", "")
INGEST_PORT = int(os.environ.get("INGEST_PORT", "8081"))
WEB_PORT = int(os.environ.get("WEB_PORT", "8080"))
DATA_FILE = os.environ.get("DATA_FILE", "/data/state.json")
OFFLINE_AFTER = int(os.environ.get("OFFLINE_AFTER", "30"))  # secondi senza notizie (l'Arduino chiama ogni 5 s)
MAX_EVENTS = 50
WAKE_MIN_INTERVAL = 30   # secondi tra due accensioni dal sito
WAKE_TTL = 60            # un comando non ritirato dal relay entro questo tempo scade
SAVE_EVERY = 60          # salvataggio dello stato su disco (subito se c'e' un evento)
BAD_SIG_EVENT_EVERY = 600
INGEST_TIMEOUT = 10      # secondi: chi resta fermo piu' a lungo su una connessione viene chiuso
WEB_TIMEOUT = 15
INGEST_MAX_CONN = 16     # connessioni aperte contemporaneamente, oltre vengono rifiutate
WEB_MAX_CONN = 32
LOGIN_MAX_FAILS = 5      # password sbagliate dallo stesso IP...
LOGIN_WINDOW = 600       # ...entro 10 minuti...
LOGIN_BLOCK = 900        # ...bloccano quell'IP per 15 minuti

EVENT_LABELS = {
    "boot": "Relay avviato",
    "wol": "Accensione inviata al PC",
    "pc_on": "PC acceso",
    "pc_off": "PC spento",
    "net_restart": "Rete del relay riavviata",
    "wake_web": "Accensione richiesta dal sito",
    "wake_expired": "Richiesta di accensione scaduta: il relay non l'ha ritirata",
    "bad_sig": "Ricevuta una richiesta con firma non valida",
    "login_block": "Bloccato un IP dopo troppe password sbagliate",
}
INT_FIELDS = ("b", "q", "uptime", "wol", "last_wol", "pc", "net_restarts", "report_fails")

RELAY_KEY = b""
lock = threading.Lock()
state = {"received_at": None, "status": {}, "events": [], "bad_sig": 0}
runtime = {
    "nonce": secrets.token_hex(8),  # il prossimo nonce valido per l'Arduino
    "pending_wake": None,           # quando e' stato premuto il pulsante (in attesa del relay)
    "last_press": 0,
    "last_save": 0,
    "last_bad_sig_event": 0,
    "last_login_event": 0,
    "last_bq": (None, -1),          # numero di avvio (b) e di messaggio (q) dell'ultima richiesta firmata
}
login_fails = {}  # ip -> [password sbagliate, inizio della finestra, bloccato fino a]


def load_state():
    try:
        with open(DATA_FILE, encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            state.update(data)
    except (OSError, ValueError):
        pass


def save_state():
    os.makedirs(os.path.dirname(DATA_FILE) or ".", exist_ok=True)
    tmp = DATA_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f)
    os.replace(tmp, DATA_FILE)
    runtime["last_save"] = time.time()


def add_event(kind, ts):
    state["events"].insert(0, {"t": ts, "kind": kind})
    del state["events"][MAX_EVENTS:]


def sign(text):
    return hmac.new(RELAY_KEY, text.encode("ascii"), hashlib.sha256).hexdigest()


def relay_online(now):
    received = state.get("received_at")
    return received is not None and now - received <= OFFLINE_AFTER


def expire_wake(now):
    pending = runtime["pending_wake"]
    if pending is not None and now - pending > WAKE_TTL:
        runtime["pending_wake"] = None
        add_event("wake_expired", int(now))
        save_state()


def client_ip(handler):
    """IP di chi fa la richiesta. Dietro un reverse proxy (che si collega da un indirizzo
    locale o privato) e' l'ultimo di X-Forwarded-For, cioe' quello aggiunto dal proxy."""
    peer = handler.client_address[0]
    try:
        addr = ipaddress.ip_address(peer)
        behind_proxy = addr.is_private or addr.is_loopback
    except ValueError:
        behind_proxy = False
    if behind_proxy:
        forwarded = handler.headers.get("X-Forwarded-For", "").split(",")[-1].strip()
        if forwarded:
            return forwarded[:45]
    return peer


class BoundedHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer con un numero massimo di connessioni contemporanee: un'ondata
    di connessioni non puo' creare thread all'infinito ed esaurire la memoria."""

    def __init__(self, address, handler, max_conn):
        super().__init__(address, handler)
        self._slots = threading.BoundedSemaphore(max_conn)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)  # troppe connessioni aperte: chiude subito
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


# ------------------------------------------------------- canale con l'Arduino

class IngestHandler(BaseHTTPRequestHandler):
    server_version = "relay-monitor"
    timeout = INGEST_TIMEOUT

    def log_message(self, fmt, *args):
        pass  # niente log a ogni richiesta dell'Arduino

    def _reply(self, code, body=""):
        data = body.encode("ascii")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if self.path != "/api/poll":
            return self._reply(404)
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self._reply(400)
        if length <= 0 or length > 1024:
            return self._reply(400)
        try:
            raw = self.rfile.read(length).decode("ascii")  # l'Arduino invia solo ASCII
        except UnicodeDecodeError:
            return self._reply(400)

        # Firma della richiesta: "...campi...&h=<hmac dei campi>"
        signed, sep, req_mac = raw.rpartition("&h=")
        req_mac = req_mac.strip().lower()
        if not sep or not hmac.compare_digest(sign(signed), req_mac):
            now = time.time()
            with lock:
                state["bad_sig"] = state.get("bad_sig", 0) + 1
                # Disco e log solo insieme all'evento (al massimo ogni 10 minuti): chi
                # manda richieste a raffica senza la chiave non puo' riempirli.
                log = now - runtime["last_bad_sig_event"] > BAD_SIG_EVENT_EVERY
                if log:
                    runtime["last_bad_sig_event"] = now
                    add_event("bad_sig", int(now))
                    save_state()
                total = state["bad_sig"]
            if log:
                print(f"Firma non valida da {client_ip(self)} ({total} in totale)", flush=True)
            return self._reply(403)

        form = parse_qs(signed)
        status = {}
        for key in INT_FIELDS:
            try:
                status[key] = int(form.get(key, ["-1"])[0])
            except ValueError:
                status[key] = -1
        status["ip"] = form.get("ip", [""])[0][:15]
        event = form.get("event", ["status"])[0][:20]
        nonce = form.get("n", [""])[0]

        now = time.time()
        with lock:
            # Una richiesta firmata ma gia' vista (stesso avvio, numero di messaggio non
            # crescente) e' un messaggio intercettato e rimandato: rifiutata senza cambiare
            # il nonce, cosi' il relay non perde la sincronia.
            last_b, last_q = runtime["last_bq"]
            if status["b"] == last_b and status["q"] <= last_q:
                replay = True
            else:
                replay = False
                runtime["last_bq"] = (status["b"], status["q"])
        if replay:
            return self._reply(409)

        with lock:
            # Il nonce vale una volta sola: una richiesta copiata non viene accettata.
            accepted = hmac.compare_digest(nonce.encode("utf-8"), runtime["nonce"].encode("ascii"))
            runtime["nonce"] = secrets.token_hex(8)
            wake = 0
            if accepted:
                prev = state.get("status") or {}
                changed = event != "status"
                if event in EVENT_LABELS:
                    add_event(event, int(now))
                if prev and prev.get("b") == status["b"] and status["net_restarts"] > prev.get("net_restarts", 0):
                    add_event("net_restart", int(now))
                    changed = True
                state["status"] = status
                state["received_at"] = int(now)

                pending = runtime["pending_wake"]
                if pending is not None:
                    last_wol = status["last_wol"]
                    if event == "wol" or (last_wol >= 0 and now - last_wol >= pending - 2):
                        runtime["pending_wake"] = None  # il relay ha gia' acceso il PC
                    else:
                        expire_wake(now)
                if runtime["pending_wake"] is not None:
                    wake = 1
                if changed or now - runtime["last_save"] >= SAVE_EVERY:
                    save_state()
            body = f"n={runtime['nonce']}&ok={int(accepted)}&w={wake}"

        # La firma della risposta include la firma della richiesta.
        self._reply(200, f"{body}&h={sign(req_mac + '&' + body)}")

    def do_GET(self):
        self._reply(404)


# ---------------------------------------------------------------- pagina web

def fmt_age(seconds):
    if seconds is None or seconds < 0:
        return "-"
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds} s"
    if seconds < 3600:
        return f"{seconds // 60} min"
    if seconds < 86400:
        return f"{seconds // 3600} h {seconds % 3600 // 60} min"
    return f"{seconds // 86400} g {seconds % 86400 // 3600} h"


def fmt_time(ts):
    return time.strftime("%d/%m %H:%M:%S", time.localtime(ts))


NOTICES = {
    "queued": ("ok", "Comando inviato: il relay lo ritira entro pochi secondi e accende il PC."),
    "offline": ("warn", f"Comando in coda, ma il relay non risponde: se non si ricollega entro {WAKE_TTL} secondi la richiesta scade."),
    "wait": ("warn", f"Accensione appena richiesta: riprova tra {WAKE_MIN_INTERVAL} secondi."),
    "pending": ("warn", "C'è già una richiesta di accensione in attesa del relay."),
}


def render_page(msg=""):
    now = int(time.time())
    with lock:
        expire_wake(now)
        st = dict(state.get("status") or {})
        received = state.get("received_at")
        events = list(state.get("events") or [])
        bad_sig = state.get("bad_sig", 0)
        pending = runtime["pending_wake"]
        online = relay_online(now)
    since = now - received if received else None

    if not received:
        relay_txt, relay_cls = "Nessun dato ricevuto", "warn"
    elif online:
        relay_txt, relay_cls = "Online", "ok"
    else:
        relay_txt, relay_cls = "Offline", "bad"

    pc = st.get("pc", -1)
    if not online:
        pc_txt, pc_cls = "Sconosciuto (relay offline)", "warn"
    elif pc == 1:
        pc_txt, pc_cls = "Acceso", "ok"
    elif pc == 0:
        pc_txt, pc_cls = "Spento", "off"
    else:
        pc_txt, pc_cls = "Sconosciuto", "warn"

    last_wol = st.get("last_wol", -1)
    if last_wol is not None and last_wol >= 0 and received:
        last_wol_txt = f"{fmt_age(since + last_wol)} fa"
    else:
        last_wol_txt = "nessuna dall'ultimo riavvio"

    notice_html = ""
    if msg in NOTICES:
        cls, text = NOTICES[msg]
        notice_html = f'<p class="notice {cls}">{html.escape(text)}</p>'

    pc_on = online and pc == 1
    if pending is not None:
        label, disabled = f"In attesa del relay… ({fmt_age(now - pending)})", True
    elif pc_on:
        # Con il PC in sospensione la scheda di rete puo' rispondere all'ARP al posto del
        # PC (ARP offload), che quindi risulta acceso: il pulsante resta usabile.
        label, disabled = "Il PC risulta acceso · Invia comunque", False
    else:
        label, disabled = "Accendi il PC", False
    btn_cls = ' class="secondary"' if pc_on and pending is None else ""
    wake_html = (
        '<form method="post" action="/wake" class="wake">'
        f'<button type="submit"{btn_cls}{" disabled" if disabled else ""}>{html.escape(label)}</button></form>'
    )

    rows = [
        ("Ultimo contatto", f"{fmt_age(since)} fa" if since is not None else "-"),
        ("Accensioni inviate", f"{st.get('wol', 0)} (ultima: {last_wol_txt})"),
        ("Relay acceso da", fmt_age(st.get("uptime"))),
        ("Riavvii della rete", str(st.get("net_restarts", 0))),
        ("Contatti falliti", str(st.get("report_fails", 0))),
        ("Firme non valide", str(bad_sig)),
        ("IP locale", st.get("ip") or "-"),
    ]
    rows_html = "".join(
        f"<tr><th>{html.escape(k)}</th><td>{html.escape(v)}</td></tr>" for k, v in rows
    )
    ev_html = "".join(
        f"<li><span>{fmt_time(e['t'])}</span>{html.escape(EVENT_LABELS.get(e['kind'], e['kind']))}</li>"
        for e in events[:20]
    ) or "<li>Nessun evento</li>"
    refresh = 5 if pending is not None else 30

    return f"""<!DOCTYPE html>
<html lang="it"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="{refresh};url=/">
<title>Relay WoL</title>
<style>
body{{font-family:system-ui,sans-serif;background:#f5f4ef;color:#1d1d1b;margin:0;padding:16px}}
main{{max-width:520px;margin:0 auto}}
h1{{font-size:20px;font-weight:600;margin:4px 0 16px}}
.cards{{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:16px}}
.card{{background:#fff;border-radius:12px;padding:14px;border:1px solid #e4e1d6}}
.card small{{color:#6b6659;display:block;margin-bottom:6px}}
.card b{{font-size:18px}}
.ok b{{color:#2f7d32}} .bad b{{color:#c62828}} .warn b{{color:#a86b00}} .off b{{color:#555}}
table{{width:100%;background:#fff;border-radius:12px;border:1px solid #e4e1d6;border-collapse:separate;border-spacing:0;margin-bottom:16px}}
th,td{{text-align:left;padding:9px 14px;border-bottom:1px solid #eeebe2;font-size:14px}}
th{{color:#6b6659;font-weight:500;width:45%}}
tr:last-child th,tr:last-child td{{border-bottom:0}}
ul{{list-style:none;padding:0;margin:0;background:#fff;border-radius:12px;border:1px solid #e4e1d6}}
li{{padding:9px 14px;border-bottom:1px solid #eeebe2;font-size:14px}}
li:last-child{{border-bottom:0}}
li span{{color:#6b6659;margin-right:10px;font-variant-numeric:tabular-nums}}
h2{{font-size:15px;font-weight:600;margin:0 0 8px}}
footer{{color:#8a8578;font-size:12px;margin-top:12px}}
.wake{{margin:0 0 16px}}
.wake button{{width:100%;padding:14px;font-size:16px;font-weight:600;border:0;border-radius:12px;background:#2f7d32;color:#fff;cursor:pointer}}
.wake button.secondary{{background:#6b6659}}
.wake button:disabled{{background:#c9c5b8;color:#6b6659;cursor:default}}
.notice{{padding:10px 14px;border-radius:12px;font-size:14px;margin:0 0 12px;background:#fff;border:1px solid #e4e1d6}}
.notice.ok{{color:#2f7d32}} .notice.warn{{color:#a86b00}} .notice.bad{{color:#c62828}}
</style></head><body><main>
<h1>Relay Wake on LAN</h1>
{notice_html}
<div class="cards">
<div class="card {relay_cls}"><small>Relay</small><b>{html.escape(relay_txt)}</b></div>
<div class="card {pc_cls}"><small>PC</small><b>{html.escape(pc_txt)}</b></div>
</div>
{wake_html}
<table>{rows_html}</table>
<h2>Eventi recenti</h2>
<ul>{ev_html}</ul>
<footer>Aggiornata alle {fmt_time(now)}, si ricarica ogni {refresh} secondi.</footer>
</main></body></html>"""


def request_wake():
    now = time.time()
    with lock:
        expire_wake(now)
        if runtime["pending_wake"] is not None:
            return "pending"
        if now - runtime["last_press"] < WAKE_MIN_INTERVAL:
            return "wait"
        runtime["pending_wake"] = now
        runtime["last_press"] = now
        add_event("wake_web", int(now))
        save_state()
        online = relay_online(now)
    print("Accensione richiesta dal sito", flush=True)
    return "queued" if online else "offline"


def login_failed(ip, now):
    """Conta una password sbagliata. Restituisce True se ora l'IP e' bloccato."""
    with lock:
        if ip not in login_fails and len(login_fails) >= 1000:
            # Niente crescita infinita: toglie le voci scadute, se non basta la piu' vecchia.
            for k in [k for k, e in login_fails.items() if e[2] <= now and now - e[1] > LOGIN_WINDOW]:
                del login_fails[k]
            if len(login_fails) >= 1000:
                del login_fails[min(login_fails, key=lambda k: login_fails[k][1])]
        entry = login_fails.get(ip)
        if entry is None or now - entry[1] > LOGIN_WINDOW:
            entry = login_fails[ip] = [0, now, 0]
        entry[0] += 1
        if entry[0] < LOGIN_MAX_FAILS:
            return False
        entry[:] = [0, now, now + LOGIN_BLOCK]
        if now - runtime["last_login_event"] > BAD_SIG_EVENT_EVERY:
            runtime["last_login_event"] = now
            add_event("login_block", int(now))
            save_state()
    print(f"IP {ip} bloccato per {LOGIN_BLOCK // 60} minuti: troppe password sbagliate", flush=True)
    return True


def login_blocked_for(ip, now):
    """Secondi di blocco rimasti per questo IP (0 se non e' bloccato)."""
    with lock:
        entry = login_fails.get(ip)
        return max(0, int(entry[2] - now)) if entry else 0


class WebHandler(BaseHTTPRequestHandler):
    server_version = "relay-monitor"
    timeout = WEB_TIMEOUT

    def log_message(self, fmt, *args):
        pass

    def _credentials_ok(self):
        """True: credenziali giuste; False: sbagliate; None: il browser non le ha ancora inviate."""
        header = self.headers.get("Authorization", "")
        if not header.startswith("Basic "):
            return None
        try:
            # Confronto in bytes: compare_digest non accetta stringhe con caratteri non ASCII.
            user, sep, pwd = base64.b64decode(header[6:], validate=True).partition(b":")
        except ValueError:  # base64 non valido (binascii.Error) o caratteri non ASCII
            return False
        if not sep:
            return False
        user_ok = hmac.compare_digest(user, WEB_USER.encode("utf-8"))
        pass_ok = hmac.compare_digest(pwd, WEB_PASS.encode("utf-8"))
        return user_ok and pass_ok

    def _login(self):
        """Controlla utente e password. Se non vanno bene risponde (401 o 429) e da' False."""
        ip = client_ip(self)
        now = time.time()
        wait = login_blocked_for(ip, now)
        if wait:
            self._send(429, "Troppi tentativi sbagliati: riprova più tardi.",
                       "text/plain; charset=utf-8", {"Retry-After": str(wait)})
            return False
        ok = self._credentials_ok()
        if ok:
            with lock:
                login_fails.pop(ip, None)
            return True
        if ok is False:
            login_failed(ip, now)
        self._deny()
        return False

    def _send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _deny(self):
        return self._send(401, "Accesso negato", "text/plain",
                          {"WWW-Authenticate": 'Basic realm="Relay WoL"'})

    def _same_origin(self):
        # Il browser invia la password a ogni richiesta: senza questo controllo un altro
        # sito potrebbe far premere il pulsante a tua insaputa (CSRF).
        source = self.headers.get("Origin") or self.headers.get("Referer")
        if not source:
            return False
        return urlsplit(source).netloc == self.headers.get("Host", "")

    def do_GET(self):
        path = urlsplit(self.path)
        if path.path == "/health":
            return self._send(200, "ok", "text/plain")
        if not self._login():
            return
        if path.path == "/":
            msg = parse_qs(path.query).get("wake", [""])[0]
            return self._send(200, render_page(msg))
        if path.path == "/api/state":
            with lock:
                body = json.dumps(state)
            return self._send(200, body, "application/json")
        self._send(404, "Non trovato", "text/plain")

    def do_POST(self):
        if not self._login():
            return
        if self.path != "/wake":
            return self._send(404, "Non trovato", "text/plain")
        if not self._same_origin():
            return self._send(403, "Richiesta non permessa", "text/plain")
        result = request_wake()
        self._send(303, "", "text/plain", {"Location": f"/?wake={result}"})


def main():
    global RELAY_KEY
    try:
        RELAY_KEY = bytes.fromhex(RELAY_KEY_HEX)
    except ValueError:
        RELAY_KEY = b""
    if len(RELAY_KEY) != 32 or not any(RELAY_KEY):
        raise SystemExit("Imposta RELAY_KEY nel file .env: 64 cifre esadecimali (openssl rand -hex 32).")
    if not WEB_USER or not WEB_PASS:
        raise SystemExit("Imposta WEB_USER e WEB_PASS nel file .env.")
    if WEB_USER.lower() in ("admin", "root", "user", "relay"):
        print(f"ATTENZIONE: WEB_USER '{WEB_USER}' e' tra i primi nomi che si provano, scegline un altro.", flush=True)
    if len(WEB_PASS) < 16:
        print("ATTENZIONE: WEB_PASS e' corta, usane una di almeno 16 caratteri (openssl rand -base64 18).", flush=True)
    load_state()
    last = state.get("status") or {}
    runtime["last_bq"] = (last.get("b"), last.get("q", -1))
    ingest = BoundedHTTPServer(("0.0.0.0", INGEST_PORT), IngestHandler, INGEST_MAX_CONN)
    web = BoundedHTTPServer(("0.0.0.0", WEB_PORT), WebHandler, WEB_MAX_CONN)
    threading.Thread(target=ingest.serve_forever, daemon=True).start()
    print(f"Canale con l'Arduino sulla porta {INGEST_PORT}, pagina web sulla porta {WEB_PORT}", flush=True)
    web.serve_forever()


if __name__ == "__main__":
    main()
