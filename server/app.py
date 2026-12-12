"""Relay WoL monitor.

Riceve lo stato inviato dall'Arduino (HTTP, porta INGEST_PORT) e mostra una
pagina web protetta da password (porta WEB_PORT) con lo stato del relay e del PC.

Solo libreria standard di Python: nessuna dipendenza da installare.
"""

import base64
import hmac
import html
import json
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

RELAY_TOKEN = os.environ.get("RELAY_TOKEN", "")
WEB_USER = os.environ.get("WEB_USER", "admin")
WEB_PASS = os.environ.get("WEB_PASS", "")
INGEST_PORT = int(os.environ.get("INGEST_PORT", "8081"))
WEB_PORT = int(os.environ.get("WEB_PORT", "8080"))
DATA_FILE = os.environ.get("DATA_FILE", "/data/state.json")
OFFLINE_AFTER = int(os.environ.get("OFFLINE_AFTER", "180"))  # secondi senza notizie
MAX_EVENTS = 50

# Pulsante "Accendi il PC": il server invia il magic packet al router di casa (come l'app del telefono).
WOL_HOST = os.environ.get("WOL_HOST", "").strip()          # DDNS di casa, es. casa.duckdns.org
WOL_PORT = int(os.environ.get("WOL_PORT", "9"))           # porta UDP inoltrata dal router all'Arduino
PC_MAC = os.environ.get("PC_MAC", "").strip()              # es. 00:11:22:33:44:55
WOL_PASSWORD = os.environ.get("WOL_PASSWORD", "").strip()  # SecureOn, es. 3A:7F:12:C4:9B:E0
WAKE_MIN_INTERVAL = 30                                     # secondi tra due accensioni dal sito

EVENT_LABELS = {
    "boot": "Relay avviato",
    "wol": "Accensione inviata al PC",
    "pc_on": "PC acceso",
    "pc_off": "PC spento",
    "net_restart": "Rete del relay riavviata",
    "wake_web": "Accensione richiesta dal sito",
}
INT_FIELDS = ("uptime", "wol", "last_wol", "ignored", "badpw", "pc", "net_restarts", "report_fails")

lock = threading.Lock()
state = {"received_at": None, "status": {}, "events": []}


def load_state():
    global state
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


def add_event(kind, ts):
    state["events"].insert(0, {"t": ts, "kind": kind})
    del state["events"][MAX_EVENTS:]


# --------------------------------------------------------------- wake on lan

def parse_hex6(value, name):
    """Converte "00:11:22:33:44:55" (o con -) in 6 byte."""
    parts = value.replace("-", ":").split(":")
    try:
        data = bytes(int(p, 16) for p in parts)
    except ValueError:
        data = b""
    if len(data) != 6 or any(len(p) != 2 for p in parts):
        raise SystemExit(f"{name} non valido: servono 6 byte esadecimali, es. 3A:7F:12:C4:9B:E0")
    return data


WAKE_PACKET = None
last_wake = 0


def send_wake():
    """Invia il magic packet al router di casa. Ritorna un messaggio di esito."""
    global last_wake
    now = time.time()
    with lock:
        if now - last_wake < WAKE_MIN_INTERVAL:
            return "wait"
        last_wake = now
    try:
        addr = socket.getaddrinfo(WOL_HOST, WOL_PORT, socket.AF_INET, socket.SOCK_DGRAM)[0][4]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            # 3 copie: e' UDP e qualcuna potrebbe perdersi; l'Arduino ignora i doppioni.
            for _ in range(3):
                s.sendto(WAKE_PACKET, addr)
                time.sleep(0.2)
    except OSError as e:
        print(f"Invio accensione non riuscito: {e}", flush=True)
        with lock:
            last_wake = 0
        return "error"
    with lock:
        add_event("wake_web", int(now))
        save_state()
    print(f"Accensione inviata a {WOL_HOST}:{WOL_PORT}", flush=True)
    return "ok"


# ------------------------------------------------------------------ ingest

class IngestHandler(BaseHTTPRequestHandler):
    server_version = "relay-monitor"

    def log_message(self, fmt, *args):
        pass  # niente log a ogni richiesta dell'Arduino

    def _reply(self, code):
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    def do_POST(self):
        if self.path != "/api/status":
            return self._reply(404)
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self._reply(400)
        if length <= 0 or length > 2048:
            return self._reply(400)
        form = parse_qs(self.rfile.read(length).decode("ascii", "replace"))
        token = form.get("token", [""])[0]
        if not RELAY_TOKEN or not hmac.compare_digest(token, RELAY_TOKEN):
            return self._reply(403)

        status = {}
        for key in INT_FIELDS:
            try:
                status[key] = int(form.get(key, ["-1"])[0])
            except ValueError:
                status[key] = -1
        status["ip"] = form.get("ip", [""])[0][:15]
        event = form.get("event", ["status"])[0][:20]

        now = int(time.time())
        with lock:
            prev = state.get("status") or {}
            if event in EVENT_LABELS:
                add_event(event, now)
            if prev and status["net_restarts"] > prev.get("net_restarts", 0):
                add_event("net_restart", now)
            state["status"] = status
            state["received_at"] = now
            save_state()
        self._reply(204)

    def do_GET(self):
        self._reply(404)


# --------------------------------------------------------------------- web

def fmt_age(seconds):
    if seconds is None or seconds < 0:
        return "-"
    if seconds < 60:
        return f"{seconds} s"
    if seconds < 3600:
        return f"{seconds // 60} min"
    if seconds < 86400:
        return f"{seconds // 3600} h {seconds % 3600 // 60} min"
    return f"{seconds // 86400} g {seconds % 86400 // 3600} h"


def fmt_time(ts):
    return time.strftime("%d/%m %H:%M:%S", time.localtime(ts))


def render_page(msg=""):
    with lock:
        st = dict(state.get("status") or {})
        received = state.get("received_at")
        events = list(state.get("events") or [])
    now = int(time.time())
    since = now - received if received else None
    online = since is not None and since <= OFFLINE_AFTER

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

    notices = {
        "ok": ("ok", "Accensione inviata: il PC dovrebbe risultare acceso entro un minuto."),
        "wait": ("warn", f"Accensione appena inviata: riprova tra {WAKE_MIN_INTERVAL} secondi."),
        "error": ("bad", "Invio non riuscito: controlla WOL_HOST nel file .env e i log del container."),
    }
    notice_html = ""
    if msg in notices:
        cls, text = notices[msg]
        notice_html = f'<p class="notice {cls}">{html.escape(text)}</p>'

    wake_html = ""
    if WAKE_PACKET:
        pc_on = online and pc == 1
        wake_html = (
            '<form method="post" action="/wake" class="wake">'
            f'<button type="submit"{" disabled" if pc_on else ""}>'
            f'{"Il PC è già acceso" if pc_on else "Accendi il PC"}</button></form>'
        )

    rows = [
        ("Ultimo contatto", f"{fmt_age(since)} fa" if since is not None else "-"),
        ("Accensioni inviate", f"{st.get('wol', 0)} (ultima: {last_wol_txt})"),
        ("Pacchetti scartati", str(st.get("ignored", 0))),
        ("Password errate", str(st.get("badpw", 0))),
        ("Relay acceso da", fmt_age(st.get("uptime"))),
        ("Riavvii della rete", str(st.get("net_restarts", 0))),
        ("Invii falliti", str(st.get("report_fails", 0))),
        ("IP locale", st.get("ip") or "-"),
    ]
    rows_html = "".join(
        f"<tr><th>{html.escape(k)}</th><td>{html.escape(v)}</td></tr>" for k, v in rows
    )
    ev_html = "".join(
        f"<li><span>{fmt_time(e['t'])}</span>{html.escape(EVENT_LABELS.get(e['kind'], e['kind']))}</li>"
        for e in events[:20]
    ) or "<li>Nessun evento</li>"

    return f"""<!DOCTYPE html>
<html lang="it"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="30;url=/">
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
<footer>Aggiornata alle {fmt_time(now)}, si ricarica ogni 30 secondi.</footer>
</main></body></html>"""


class WebHandler(BaseHTTPRequestHandler):
    server_version = "relay-monitor"

    def log_message(self, fmt, *args):
        pass

    def _authorized(self):
        header = self.headers.get("Authorization", "")
        if not header.startswith("Basic ") or not WEB_PASS:
            return False
        try:
            user, _, pwd = base64.b64decode(header[6:]).decode("utf-8").partition(":")
        except (ValueError, UnicodeDecodeError):
            return False
        return hmac.compare_digest(user, WEB_USER) and hmac.compare_digest(pwd, WEB_PASS)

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
        if not self._authorized():
            return self._deny()
        if path.path == "/":
            msg = parse_qs(path.query).get("wake", [""])[0]
            return self._send(200, render_page(msg))
        if path.path == "/api/state":
            with lock:
                body = json.dumps(state)
            return self._send(200, body, "application/json")
        self._send(404, "Non trovato", "text/plain")

    def do_POST(self):
        if not self._authorized():
            return self._deny()
        if self.path != "/wake" or not WAKE_PACKET:
            return self._send(404, "Non trovato", "text/plain")
        if not self._same_origin():
            return self._send(403, "Richiesta non permessa", "text/plain")
        result = send_wake()
        self._send(303, "", "text/plain", {"Location": f"/?wake={result}"})


def main():
    global WAKE_PACKET
    if not RELAY_TOKEN or not WEB_PASS:
        raise SystemExit("Imposta RELAY_TOKEN e WEB_PASS (file .env).")
    if WOL_HOST and PC_MAC:
        mac = parse_hex6(PC_MAC, "PC_MAC")
        WAKE_PACKET = b"\xff" * 6 + mac * 16
        if WOL_PASSWORD:
            WAKE_PACKET += parse_hex6(WOL_PASSWORD, "WOL_PASSWORD")
        print(f"Pulsante di accensione attivo (verso {WOL_HOST}:{WOL_PORT})", flush=True)
    load_state()
    ingest = ThreadingHTTPServer(("0.0.0.0", INGEST_PORT), IngestHandler)
    web = ThreadingHTTPServer(("0.0.0.0", WEB_PORT), WebHandler)
    threading.Thread(target=ingest.serve_forever, daemon=True).start()
    print(f"Ricezione dati dall'Arduino sulla porta {INGEST_PORT}, pagina web sulla porta {WEB_PORT}", flush=True)
    web.serve_forever()


if __name__ == "__main__":
    main()
