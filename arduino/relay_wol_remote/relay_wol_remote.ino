// =====================================================================
//  Relay Wake on LAN con server di controllo
//  Arduino Uno + modulo Ethernet W5500 + LCD 1602 + LED
// =====================================================================
//
// Cosa fa:
//  - ogni 5 secondi chiede al tuo server se deve accendere il PC e gli invia lo
//    stato; se il server lo chiede, manda il magic packet in broadcast e il PC
//    si accende. Il server non ha bisogno di raggiungere l'Arduino: sul router
//    di casa non serve aprire nessuna porta;
//  - ogni messaggio, nei due sensi, e' firmato con HMAC-SHA256 e una chiave
//    segreta (RELAY_KEY in config.h). Il server cambia a ogni risposta un numero
//    usa e getta (nonce) e firma le risposte legandole alla richiesta: i messaggi
//    intercettati non si possono ne' falsificare ne' riusare;
//  - ogni 30 secondi controlla se il PC e' acceso (richiesta ARP: Windows
//    risponde anche con il firewall attivo);
//  - si ripara da solo (cavo, modulo, DHCP) e un watchdog lo riavvia se si blocca.
//
// Collegamenti:
//  Modulo W5500: SCLK -> D13, SCS -> D10, MOSI -> D11, MISO -> D12,
//                5V -> 5V dell'Arduino, GND -> GND dell'Arduino. Pin 3.3V NON collegato.
//  LCD 1602:     VSS -> GND, VDD -> 5V (IOREF), V0 -> centrale potenziometro,
//                RS -> D7, RW -> GND, E -> D8, D4..D7 -> A0..A3,
//                A (pin 15) -> 220 ohm -> D9, K (pin 16) -> GND.
//  LED:          D5 -> 220 ohm -> gamba lunga; gamba corta -> GND.
//
// LED:
//  3 lampeggi            = accensione inviata al PC
//  lampo brevissimo/min  = contatto con il server riuscito
//  lampeggio lento       = rete assente o cavo scollegato
//
// DA CONFIGURARE: copia config.example.h in config.h e inserisci i tuoi dati.

#include <SPI.h>
#include <Ethernet.h>
#include <EthernetUdp.h>
#include <Dns.h>
#include <LiquidCrystal.h>
#include <EEPROM.h>
#include <avr/wdt.h>
#include "hmac_sha256.h"

// ============================ CONFIGURAZIONE ============================
// I dati personali (MAC e IP del PC, server, chiave) stanno in config.h,
// che NON va caricato su git. Copia config.example.h in config.h e modificalo.
#include "config.h"

const unsigned int WOL_PORT = 9;
const unsigned int SEND_PORT = 8888;

const unsigned long POLL_MS = 5000UL;                // contatto con il server
const unsigned long POLL_RETRY_MS = 15000UL;         // ...piu' rado se il server non risponde
const unsigned long MIN_WOL_INTERVAL_MS = 30000UL;   // al massimo un'accensione ogni 30 s
const unsigned long PC_CHECK_MS = 30000UL;           // controllo PC acceso
const unsigned long DNS_REFRESH_MS = 3600000UL;      // rilegge l'IP del server ogni ora
const unsigned long LINK_CHECK_MS = 2000UL;
const unsigned long CHIP_CHECK_MS = 60000UL;
const unsigned long DHCP_MAINTAIN_MS = 10000UL;
const unsigned long NET_RETRY_MS = 30000UL;
const unsigned long PAGE_MS = 3000UL;                // cambio pagina della seconda riga del display
const unsigned long LCD_REINIT_MS = 60000UL;         // reinizializza il display (ripara caratteri strani)

// Retroilluminazione: 0 = sempre accesa; altrimenti si spegne dopo questi ms
// e si riaccende per lo stesso tempo a ogni accensione inviata.
const unsigned long BACKLIGHT_MS = 0;

const int CS_PIN = 10;
const int LED_PIN = 5;
const int BACKLIGHT_PIN = 9;

// ======================================================================

LiquidCrystal lcd(7, 8, A0, A1, A2, A3);  // RS, E, D4, D5, D6, D7

EthernetUDP udpOut;
IPAddress broadcastIp;
IPAddress serverIp;
bool serverIpValid = false;

enum NetState { NET_DOWN, NET_UP, NET_NO_LINK };
NetState netState = NET_DOWN;
bool noHardware = false;

// Sicurezza: chiave, numero di avvio (in EEPROM, cresce a ogni accensione dell'Arduino),
// numero del messaggio e nonce ricevuto dal server per la richiesta successiva.
uint8_t relayKey[32];
bool keyOk = false;
uint32_t bootCount = 0;
uint32_t seq = 0;
char nonce[17] = "0";
bool wakeRequested = false;

unsigned int wolCount = 0;
unsigned int netRestarts = 0;
unsigned int reportFails = 0;
unsigned long lastWolMs = 0;
bool hasWol = false;
int pcState = -1;            // -1 sconosciuto, 0 spento, 1 acceso
bool lastReportOk = false;
bool everReported = false;

unsigned long lastNetAttempt = 0, lastLinkCheck = 0, lastChipCheck = 0, lastMaintain = 0;
unsigned long lastPcCheck = 0, lastPoll = 0, lastDns = 0, lastPage = 0, lastBlinkMs = 0;
unsigned long backlightOnSince = 0, msgUntil = 0;
byte chipFailures = 0;
byte page = 0;

// ----------------------------- display ------------------------------

void lcdLine(byte row, const __FlashStringHelper* text) {
  lcd.setCursor(0, row);
  int n = lcd.print(text);
  for (int i = n; i < 16; i++) lcd.print(' ');
}

void showMessage(const __FlashStringHelper* text) {
  lcdLine(1, text);
  msgUntil = millis() + 3000UL;
}

void showTopLine() {
  lcd.setCursor(0, 0);
  int n = 0;
  if (netState == NET_DOWN) {
    n = lcd.print(F("Relay WoL"));
  } else {
    IPAddress ip = Ethernet.localIP();
    for (int i = 0; i < 4; i++) {
      n += lcd.print(ip[i]);
      if (i < 3) n += lcd.print('.');
    }
  }
  for (int i = n; i < 16; i++) lcd.print(' ');
}

int printAge(unsigned long s) {
  int n;
  if (s < 60) { n = lcd.print(s); n += lcd.print('s'); }
  else if (s < 3600) { n = lcd.print(s / 60); n += lcd.print('m'); }
  else if (s < 86400UL) { n = lcd.print(s / 3600); n += lcd.print('h'); }
  else { n = lcd.print(s / 86400UL); n += lcd.print('g'); }
  return n;
}

// Seconda riga: con la rete attiva alterna 3 pagine (relay, PC, server)
void showStatus() {
  if (netState == NET_NO_LINK) { lcdLine(1, F("Cavo scollegato!")); return; }
  if (netState == NET_DOWN) { lcdLine(1, noHardware ? F("Modulo assente?") : F("Rete assente")); return; }

  lcd.setCursor(0, 1);
  int n = 0;
  if (page == 0) {
    if (!hasWol) {
      n = lcd.print(F("Pronto"));
    } else {
      n = lcd.print(F("WoL #"));
      n += lcd.print(wolCount);
      n += lcd.print(' ');
      n += printAge((millis() - lastWolMs) / 1000UL);
      n += lcd.print(F(" fa"));
    }
  } else if (page == 1) {
    n = lcd.print(F("PC: "));
    if (pcState == 1) n += lcd.print(F("acceso"));
    else if (pcState == 0) n += lcd.print(F("spento"));
    else n += lcd.print(F("?"));
  } else {
    n = lcd.print(F("Server: "));
    if (!keyOk) n += lcd.print(F("chiave?"));
    else if (!everReported && reportFails == 0) n += lcd.print(F("..."));
    else n += lcd.print(lastReportOk ? F("OK") : F("errore"));
  }
  for (int i = n; i < 16; i++) lcd.print(' ');
}

void backlightOn() {
  digitalWrite(BACKLIGHT_PIN, HIGH);
  backlightOnSince = millis();
}

// ------------------------------- LED --------------------------------

void blinkLed(byte times, unsigned int ms) {
  for (byte i = 0; i < times; i++) {
    digitalWrite(LED_PIN, HIGH);
    delay(ms);
    digitalWrite(LED_PIN, LOW);
    if (i < times - 1) delay(ms);
  }
}

// Lampeggio lento quando la rete non c'e' (senza bloccare il programma)
void updateLed() {
  if (netState == NET_UP) return;
  digitalWrite(LED_PIN, (millis() / 1000UL) % 2 ? HIGH : LOW);
}

// ------------------------------ rete --------------------------------

byte readChipVersion() {
  SPI.beginTransaction(SPISettings(1000000, MSBFIRST, SPI_MODE0));
  digitalWrite(CS_PIN, LOW);
  SPI.transfer(0x00);
  SPI.transfer(0x39);
  SPI.transfer(0x00);
  byte v = SPI.transfer(0x00);
  digitalWrite(CS_PIN, HIGH);
  SPI.endTransaction();
  return v;
}

// Risolve il nome del server (a watchdog sospeso: il DNS puo' richiedere qualche secondo)
void resolveServer() {
  wdt_disable();
  DNSClient dns;
  dns.begin(Ethernet.dnsServerIP());
  IPAddress ip;
  if (dns.getHostByName(SERVER_HOST, ip, 3000) == 1) {
    serverIp = ip;
    serverIpValid = true;
    Serial.print(F("Server: ")); Serial.println(serverIp);
  } else {
    serverIpValid = false;
    Serial.println(F("DNS: nome del server non risolto"));
  }
  lastDns = millis();
  wdt_enable(WDTO_8S);
}

bool startNetwork() {
  wdt_disable();
  lcdLine(1, F("Avvio rete..."));
  Serial.println(F("Avvio rete (DHCP)..."));
  udpOut.stop();
  Ethernet.init(CS_PIN);
  bool ok = Ethernet.begin(arduinoMac, 10000UL, 4000UL);
  unsigned long now = millis();
  lastNetAttempt = lastLinkCheck = lastChipCheck = lastMaintain = now;
  chipFailures = 0;

  if (ok) {
    noHardware = false;
    IPAddress ip = Ethernet.localIP();
    IPAddress mask = Ethernet.subnetMask();
    for (int i = 0; i < 4; i++) broadcastIp[i] = ip[i] | (~mask[i] & 0xFF);
    udpOut.begin(SEND_PORT);
    netState = NET_UP;
    digitalWrite(LED_PIN, LOW);
    Serial.print(F("  IP: ")); Serial.println(ip);
    resolveServer();
    lastPcCheck = now - PC_CHECK_MS + 2000UL;      // primo controllo del PC tra 2 s
    lastPoll = now - POLL_MS + 1000UL;              // primo contatto col server tra 1 s
  } else {
    noHardware = (Ethernet.hardwareStatus() == EthernetNoHardware);
    netState = (!noHardware && Ethernet.linkStatus() == LinkOFF) ? NET_NO_LINK : NET_DOWN;
    Serial.println(noHardware ? F("  Modulo W5500 non trovato.") : F("  Rete non disponibile."));
  }
  showTopLine();
  showStatus();
  wdt_enable(WDTO_8S);
  return ok;
}

void restartNetwork() {
  netRestarts++;
  startNetwork();
}

void checkNetwork() {
  unsigned long now = millis();

  if (netState == NET_DOWN) {
    if (now - lastNetAttempt > NET_RETRY_MS) startNetwork();
    return;
  }

  if (now - lastLinkCheck > LINK_CHECK_MS) {
    lastLinkCheck = now;
    EthernetLinkStatus ls = Ethernet.linkStatus();
    if (ls == LinkOFF && netState == NET_UP) {
      netState = NET_NO_LINK;
      Serial.println(F("Cavo di rete scollegato."));
      showStatus();
    } else if (ls == LinkON && netState == NET_NO_LINK) {
      Serial.println(F("Cavo di nuovo collegato."));
      restartNetwork();
      return;
    }
  }
  if (netState != NET_UP) return;

  if (now - lastMaintain > DHCP_MAINTAIN_MS) {
    lastMaintain = now;
    wdt_disable();
    int m = Ethernet.maintain();
    wdt_enable(WDTO_8S);
    if (m == 1 || m == 3) {
      Serial.println(F("Rinnovo DHCP fallito."));
      restartNetwork();
      return;
    }
  }

  if (now - lastChipCheck > CHIP_CHECK_MS) {
    lastChipCheck = now;
    byte v = readChipVersion();
    if (v != 0x04 || Ethernet.localIP()[0] == 0) {
      chipFailures++;
      Serial.print(F("Controllo modulo fallito (0x")); Serial.print(v, HEX); Serial.println(')');
      if (chipFailures >= 2) { restartNetwork(); return; }
    } else {
      chipFailures = 0;
    }
  }

  if (now - lastDns > DNS_REFRESH_MS || (!serverIpValid && now - lastDns > NET_RETRY_MS)) {
    resolveServer();
  }
}

// --------------------------- PC acceso? -----------------------------
// Invia 1 byte UDP al PC: per farlo il modulo chiede in rete "chi ha l'IP del PC?" (ARP).
// Se il PC e' acceso risponde e l'invio riesce; se e' spento l'invio va in timeout.

void checkPc() {
  if (netState != NET_UP) return;
  if (millis() - lastPcCheck < PC_CHECK_MS) return;
  lastPcCheck = millis();
  byte probe = 0;
  // I chip WIZnet saltano la richiesta ARP se la destinazione e' la stessa dell'invio
  // precedente: il PC risulterebbe sempre acceso. Un byte in broadcast (che non usa ARP)
  // cambia la destinazione, cosi' la richiesta ARP verso il PC viene ripetuta davvero.
  udpOut.beginPacket(broadcastIp, 9999);
  udpOut.write(&probe, 1);
  udpOut.endPacket();
  udpOut.beginPacket(pcIp, WOL_PORT);
  udpOut.write(&probe, 1);
  int newState = (udpOut.endPacket() == 1) ? 1 : 0;
  if (newState != pcState) {
    pcState = newState;
    Serial.println(pcState ? F("PC acceso") : F("PC spento"));
    poll(pcState ? "pc_on" : "pc_off");
  }
}

// ------------------------- firma dei messaggi -----------------------

// HMAC-SHA256 di a+b+c con la chiave, in 64 cifre esadecimali
void hmacHex(const char* a, const char* b, const char* c, char out[65]) {
  HmacSha256 mac;
  uint8_t digest[32];
  mac.begin(relayKey);
  mac.update(a);
  mac.update(b);
  mac.update(c);
  mac.finish(digest);
  toHex(digest, 32, out);
}

void loadKey() {
  char hex[65];
  strncpy_P(hex, RELAY_KEY, sizeof(hex) - 1);
  hex[64] = 0;
  keyOk = parseKey(hex, relayKey);
  if (keyOk) {
    bool allZero = true;
    for (byte i = 0; i < 32; i++) if (relayKey[i]) allZero = false;
    if (allZero) keyOk = false;
  }
  if (!keyOk) {
    Serial.println(F("ATTENZIONE: imposta RELAY_KEY in config.h (64 cifre esadecimali)!"));
    lcdLine(1, F("Imposta chiave!"));
    delay(3000);
  }
}

// Numero di avvio salvato in EEPROM: rende unica ogni richiesta anche dopo un riavvio
void loadBootCount() {
  EEPROM.get(0, bootCount);
  if (bootCount == 0xFFFFFFFFUL) bootCount = 0;
  bootCount++;
  EEPROM.put(0, bootCount);
}

// ------------------------- dialogo con il server --------------------

// Legge la risposta HTTP: true se e' "200"; il corpo finisce in out.
bool readResponse(EthernetClient& client, char* out, size_t size) {
  char first[13];
  byte col = 0, part = 0;  // part: 0 prima riga, 1 intestazioni, 2 corpo
  size_t n = 0;
  unsigned long t0 = millis();
  while (millis() - t0 < 4000UL) {
    wdt_reset();
    if (!client.available()) {
      if (!client.connected()) break;
      continue;
    }
    char c = client.read();
    if (part == 0) {
      if (c == '\n') { first[col] = 0; part = 1; col = 0; }
      else if (col < sizeof(first) - 1) first[col++] = c;
    } else if (part == 1) {
      if (c == '\n') { if (col == 0) part = 2; col = 0; }
      else if (c != '\r') col = 1;
    } else if (n < size - 1) {
      out[n++] = c;
    }
  }
  out[n] = 0;
  if (part == 0) return false;
  first[sizeof(first) - 1] = 0;
  return strstr(first, " 200") != NULL;
}

// true se la risposta contiene il campo keyP (in PROGMEM, es. "&w=") con valore esattamente "1":
// "&w=10" o "&w=1x" non valgono.
bool flagIsOne(const char* msg, const char* keyP) {
  const char* p = strstr_P(msg, keyP);
  if (p == NULL) return false;
  p += strlen_P(keyP);
  return p[0] == '1' && (p[1] == '&' || p[1] == 0);
}

// Un giro di domanda e risposta. 0 = errore, 1 = ok, 2 = nonce scaduto (da ripetere)
byte exchange(const char* event) {
  char msg[240];
  char reqMac[65];
  IPAddress ip = Ethernet.localIP();
  long lastWolAge = hasWol ? (long)((millis() - lastWolMs) / 1000UL) : -1L;
  seq++;
  int len = snprintf_P(msg, sizeof(msg),
                       PSTR("v=2&b=%lu&q=%lu&n=%s&event=%s&uptime=%lu&wol=%u&last_wol=%ld"
                            "&pc=%d&ip=%u.%u.%u.%u&net_restarts=%u&report_fails=%u"),
                       bootCount, seq, nonce, event, millis() / 1000UL, wolCount, lastWolAge,
                       pcState, ip[0], ip[1], ip[2], ip[3], netRestarts, reportFails);
  // snprintf restituisce la lunghezza che avrebbe avuto il testo intero: se non e' entrato
  // nel buffer, Content-Length sarebbe sbagliato. Non succede con i valori attuali (circa
  // 170 caratteri al massimo), ma meglio non inviare niente che una richiesta troncata.
  if (len < 0 || len >= (int)sizeof(msg)) return 0;
  hmacHex(msg, "", "", reqMac);

  EthernetClient client;
  client.setConnectionTimeout(3000);
  wdt_reset();
  if (!client.connect(serverIp, SERVER_PORT)) return 0;
  client.print(F("POST ")); client.print(SERVER_PATH); client.println(F(" HTTP/1.1"));
  client.print(F("Host: ")); client.println(SERVER_HOST);
  client.println(F("Content-Type: application/x-www-form-urlencoded"));
  client.print(F("Content-Length: ")); client.println(len + 3 + 64);
  client.println(F("Connection: close"));
  client.println();
  client.print(msg);
  client.print(F("&h="));
  client.print(reqMac);

  // La risposta riusa il buffer: "n=<nonce>&ok=<0|1>&w=<0|1>&h=<firma>"
  bool ok200 = readResponse(client, msg, sizeof(msg));
  client.stop();
  if (!ok200) return 0;

  char* sig = strstr(msg, "&h=");
  if (sig == NULL || strlen(sig + 3) < 64) return 0;
  *sig = 0;
  sig += 3;
  // La firma della risposta copre anche la firma della nostra richiesta:
  // una vecchia risposta registrata non vale per questa richiesta.
  char expect[65];
  hmacHex(reqMac, "&", msg, expect);
  byte diff = 0;
  for (byte i = 0; i < 64; i++) diff |= expect[i] ^ sig[i];
  if (diff) {
    Serial.println(F("Risposta del server con firma non valida: ignorata"));
    return 0;
  }

  char* amp = strchr(msg, '&');
  if (strncmp_P(msg, PSTR("n="), 2) != 0 || amp == NULL || amp - msg - 2 < 1 || amp - msg - 2 > 16) return 0;
  memcpy(nonce, msg + 2, amp - msg - 2);
  nonce[amp - msg - 2] = 0;
  if (flagIsOne(msg, PSTR("&w="))) wakeRequested = true;
  return flagIsOne(msg, PSTR("&ok=")) ? 1 : 2;
}

// Contatta il server: invia lo stato (con l'evento) e riceve l'eventuale comando di accensione
bool poll(const char* event) {
  if (netState != NET_UP || !serverIpValid || !keyOk) { lastReportOk = false; return false; }
  lastPoll = millis();
  byte r = exchange(event);
  if (r == 2) r = exchange(event);  // primo contatto o server riavviato: riprova con il nonce nuovo
  bool ok = (r == 1);
  lastReportOk = ok;
  if (ok) {
    everReported = true;
    if (millis() - lastBlinkMs > 60000UL) {
      lastBlinkMs = millis();
      blinkLed(1, 15);
    }
  } else {
    reportFails++;
    Serial.println(F("Contatto con il server non riuscito"));
  }
  return ok;
}

// ------------------------- accensione del PC ------------------------

bool sendMagicPacket() {
  byte packet[102];
  for (int i = 0; i < 6; i++) packet[i] = 0xFF;
  for (int r = 0; r < 16; r++)
    for (int i = 0; i < 6; i++) packet[6 + r * 6 + i] = pcMac[i];
  udpOut.beginPacket(broadcastIp, WOL_PORT);
  udpOut.write(packet, sizeof(packet));
  return udpOut.endPacket() == 1;
}

void wakePc() {
  if (hasWol && millis() - lastWolMs < MIN_WOL_INTERVAL_MS) {
    Serial.println(F("Accensione ignorata: l'ultima e' di meno di 30 s fa"));
    return;
  }
  if (sendMagicPacket()) {
    wolCount++;
    lastWolMs = millis();
    hasWol = true;
    Serial.println(F("Accensione richiesta dal server: PC svegliato"));
    if (BACKLIGHT_MS) backlightOn();
    page = 0;
    showStatus();
    blinkLed(3, 120);
    poll("wol");
    lastPcCheck = millis() - PC_CHECK_MS + 20000UL;  // ricontrolla il PC tra 20 s
  } else {
    Serial.println(F("ERRORE nell'invio del broadcast"));
    showMessage(F("Errore invio!"));
  }
}

// ----------------------------- setup --------------------------------

void setup() {
  wdt_disable();
  pinMode(LED_PIN, OUTPUT);
  pinMode(BACKLIGHT_PIN, OUTPUT);
  pinMode(CS_PIN, OUTPUT);
  digitalWrite(CS_PIN, HIGH);
  digitalWrite(LED_PIN, LOW);

  Serial.begin(9600);
  lcd.begin(16, 2);
  backlightOn();
  lcdLine(0, F("Relay WoL"));
  Serial.println(F("--- Relay Wake on LAN (server di controllo) ---"));

  loadKey();
  loadBootCount();
  Serial.print(F("Avvio n. ")); Serial.println(bootCount);

  delay(500);
  startNetwork();
  if (netState == NET_UP) poll("boot");
}

// ------------------------------ loop --------------------------------

void loop() {
  wdt_reset();

  checkNetwork();
  checkPc();
  updateLed();

  if (wakeRequested) {
    wakeRequested = false;
    wakePc();
  }

  if (netState == NET_UP && millis() - lastPoll > (lastReportOk ? POLL_MS : POLL_RETRY_MS)) {
    poll("status");
  }

  // Display: aggiorna ogni secondo, cambia pagina ogni 3 secondi
  static unsigned long lastRefresh = 0;
  if (millis() - lastRefresh > 1000UL) {
    lastRefresh = millis();
    if (millis() - lastPage > PAGE_MS) {
      lastPage = millis();
      page = (page + 1) % 3;
    }
    // In modalita' a 4 bit un disturbo sul pin E puo' sfasare il display
    // (simboli strani): reinizializzarlo ogni tanto lo rimette a posto.
    // Non durante un messaggio temporaneo, che altrimenti verrebbe cancellato.
    static unsigned long lastLcdInit = 0;
    if (millis() - lastLcdInit > LCD_REINIT_MS && (long)(millis() - msgUntil) >= 0) {
      lastLcdInit = millis();
      lcd.begin(16, 2);
    }
    showTopLine();
    if ((long)(millis() - msgUntil) >= 0) showStatus();
  }

  if (BACKLIGHT_MS && digitalRead(BACKLIGHT_PIN) == HIGH &&
      millis() - backlightOnSince > BACKLIGHT_MS) {
    digitalWrite(BACKLIGHT_PIN, LOW);
  }
}
