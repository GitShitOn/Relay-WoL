"""Simula l'Arduino per provare il server senza hardware.

Uso:  python3 prova_relay.py http://IP-DEL-SERVER:8081 CHIAVE
(CHIAVE = RELAY_KEY del file .env). Fa due contatti come l'Arduino all'avvio
(il primo con il nonce "0", che il server rifiuta, il secondo con quello nuovo)
e controlla la firma delle risposte. Solo libreria standard di Python.
"""

import hashlib
import hmac
import sys
import urllib.request

url, key = sys.argv[1].rstrip("/") + "/api/poll", bytes.fromhex(sys.argv[2])
nonce = "0"
for seq in (1, 2):
    fields = (f"v=2&b=0&q={seq}&n={nonce}&event=boot&uptime=1&wol=0&last_wol=-1"
              "&pc=0&ip=0.0.0.0&net_restarts=0&report_fails=0")
    req_mac = hmac.new(key, fields.encode(), hashlib.sha256).hexdigest()
    body = f"{fields}&h={req_mac}".encode()
    try:
        with urllib.request.urlopen(url, data=body, timeout=10) as r:
            resp = r.read().decode()
    except urllib.error.HTTPError as e:
        sys.exit(f"Il server ha risposto {e.code}" + (": chiave diversa da RELAY_KEY?" if e.code == 403 else ""))
    signed, _, sig = resp.rpartition("&h=")
    expected = hmac.new(key, f"{req_mac}&{signed}".encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        sys.exit("Risposta con firma non valida")
    fields_resp = dict(p.split("=", 1) for p in signed.split("&"))
    nonce = fields_resp["n"]
    print(f"Contatto {seq}: accettato={fields_resp['ok']}, accendi={fields_resp['w']}")
print("OK: il server risponde e firma correttamente." if fields_resp["ok"] == "1" else "Il secondo contatto non è stato accettato.")
