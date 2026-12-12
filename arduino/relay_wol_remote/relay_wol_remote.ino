// =====================================================================
//  Relay Wake on LAN con monitoraggio remoto
//  Arduino Uno + modulo Ethernet W5500 + LCD 1602 + LED
// =====================================================================
//
// Cosa fa:
//  - riceve dal router (porta UDP 9) il magic packet inviato dal telefono,
//    controlla MAC e password e lo ritrasmette in broadcast: il PC si accende;
//  - ogni 30 secondi controlla se il PC e' acceso (richiesta ARP: Windows
//    risponde anche con il firewall attivo);
//  - ogni 60 secondi, e subito dopo ogni accensione, invia lo stato al tuo
//    server (HTTP), che lo mostra in una pagina web consultabile da fuori casa;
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
//  1 lampo breve         = pacchetto scartato (non valido, password errata, troppo presto)
//  lampo brevissimo/min  = stato inviato al server correttamente
//  lampeggio lento       = rete assente o cavo scollegato
//
// DA CONFIGURARE: copia config.example.h in config.h e inserisci i tuoi dati.

#include <SPI.h>
#include <Ethernet.h>
#include <EthernetUdp.h>
#include <Dns.h>
#include <LiquidCrystal.h>
#include <avr/wdt.h>

// ============================ CONFIGURAZIONE ============================
// I dati personali (MAC e IP del PC, password, server, token) stanno in config.h,
// che NON va caricato su git. Copia config.example.h in config.h e modificalo.
#include "config.h"

const unsigned int LISTEN_PORT = 9;
const unsigned int WOL_PORT = 9;
const unsigned int SEND_PORT = 8888;

const unsigned long DUPLICATE_WINDOW_MS = 5000UL;    // copie dello stesso comando: ignorate in silenzio
const unsigned long MIN_WOL_INTERVAL_MS = 30000UL;   // al massimo un'accensione ogni 30 s
const unsigned long PC_CHECK_MS = 30000UL;           // controllo PC acceso
const unsigned long REPORT_INTERVAL_MS = 60000UL;    // invio stato al server
const unsigned long DNS_REFRESH_MS = 3600000UL;      // rilegge l'IP del server ogni ora
const unsigned long LINK_CHECK_MS = 2000UL;
const unsigned long CHIP_CHECK_MS = 60000UL;
const unsigned long DHCP_MAINTAIN_MS = 10000UL;
const unsigned long NET_RETRY_MS = 30000UL;
const unsigned long PAGE_MS = 3000UL;                // cambio pagina della seconda riga del display

// Retroilluminazione: 0 = sempre accesa; altrimenti si spegne dopo questi ms
// e si riaccende per lo stesso tempo a ogni accensione inviata.
const unsigned long BACKLIGHT_MS = 0;

const int CS_PIN = 10;
const int LED_PIN = 5;
const int BACKLIGHT_PIN = 9;

// ======================================================================

LiquidCrystal lcd(7, 8, A0, A1, A2, A3);  // RS, E, D4, D5, D6, D7

EthernetUDP udpIn;
EthernetUDP udpOut;
IPAddress broadcastIp;
IPAddress serverIp;
bool serverIpValid = false;
byte buf[128];

enum NetState { NET_DOWN, NET_UP, NET_NO_LINK };
NetState netState = NET_DOWN;
bool noHardware = false;

unsigned int wolCount = 0;
unsigned int ignoredCount = 0;
unsigned int badPwCount = 0;
unsigned int netRestarts = 0;
unsigned int reportFails = 0;
unsigned long lastWolMs = 0;
bool hasWol = false;
int pcState = -1;            // -1 sconosciuto, 0 spento, 1 acceso
bool lastReportOk = false;
bool everReported = false;

unsigned long lastNetAttempt = 0, lastLinkCheck = 0, lastChipCheck = 0, lastMaintain = 0;
unsigned long lastPcCheck = 0, lastReport = 0, lastDns = 0, lastPage = 0;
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
      n = lcd.print(F("In ascolto :"));
      n += lcd.print(LISTEN_PORT);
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
    if (!everReported && reportFails == 0) n += lcd.print(F("..."));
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
  udpIn.stop();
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
    udpIn.begin(LISTEN_PORT);
    udpOut.begin(SEND_PORT);
    netState = NET_UP;
    digitalWrite(LED_PIN, LOW);
    Serial.print(F("  IP: ")); Serial.println(ip);
    resolveServer();
    lastPcCheck = now - PC_CHECK_MS + 2000UL;      // primo controllo del PC tra 2 s
    lastReport = now - REPORT_INTERVAL_MS + 5000UL; // primo invio tra 5 s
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
    reportStatus(pcState ? "pc_on" : "pc_off");
  }
}

// ------------------------- invio al server --------------------------

bool reportStatus(const char* event) {
  if (netState != NET_UP || !serverIpValid) { lastReportOk = false; return false; }
  lastReport = millis();

  char body[230];
  IPAddress ip = Ethernet.localIP();
  long lastWolAge = hasWol ? (long)((millis() - lastWolMs) / 1000UL) : -1L;
  snprintf_P(body, sizeof(body),
             PSTR("token=%s&event=%s&uptime=%lu&wol=%u&last_wol=%ld&ignored=%u&badpw=%u"
                  "&pc=%d&ip=%u.%u.%u.%u&net_restarts=%u&report_fails=%u"),
             API_TOKEN, event, millis() / 1000UL, wolCount, lastWolAge, ignoredCount, badPwCount,
             pcState, ip[0], ip[1], ip[2], ip[3], netRestarts, reportFails);

  EthernetClient client;
  client.setConnectionTimeout(3000);
  wdt_reset();
  bool ok = false;
  if (client.connect(serverIp, SERVER_PORT)) {
    client.print(F("POST ")); client.print(SERVER_PATH); client.println(F(" HTTP/1.1"));
    client.print(F("Host: ")); client.println(SERVER_HOST);
    client.println(F("Content-Type: application/x-www-form-urlencoded"));
    client.print(F("Content-Length: ")); client.println(strlen(body));
    client.println(F("Connection: close"));
    client.println();
    client.print(body);

    // Legge la prima riga della risposta, es. "HTTP/1.1 204 No Content"
    char line[16];
    byte n = 0;
    unsigned long t0 = millis();
    while (millis() - t0 < 4000UL && n < sizeof(line) - 1) {
      wdt_reset();
      if (client.available()) {
        char c = client.read();
        if (c == '\n') break;
        line[n++] = c;
      } else if (!client.connected()) {
        break;
      }
    }
    line[n] = 0;
    ok = (strstr(line, " 200") != NULL || strstr(line, " 204") != NULL);
    client.stop();
  }

  lastReportOk = ok;
  if (ok) {
    everReported = true;
    blinkLed(1, 15);
  } else {
    reportFails++;
    Serial.println(F("Invio stato al server non riuscito"));
  }
  return ok;
}

// ------------------------- magic packet -----------------------------

bool isMagicForPc(const byte* p, int len) {
  if (len < 102) return false;
  for (int i = 0; i < 6; i++)
    if (p[i] != 0xFF) return false;
  for (int r = 0; r < 16; r++)
    for (int i = 0; i < 6; i++)
      if (p[6 + r * 6 + i] != pcMac[i]) return false;
  return true;
}

bool passwordOk(const byte* p, int len) {
  if (!REQUIRE_PASSWORD) return true;
  if (len < 108) return false;
  for (int i = 0; i < 6; i++)
    if (p[102 + i] != WOL_PASSWORD[i]) return false;
  return true;
}

bool sendMagicPacket() {
  byte packet[102];
  for (int i = 0; i < 6; i++) packet[i] = 0xFF;
  for (int r = 0; r < 16; r++)
    for (int i = 0; i < 6; i++) packet[6 + r * 6 + i] = pcMac[i];
  udpOut.beginPacket(broadcastIp, WOL_PORT);
  udpOut.write(packet, sizeof(packet));
  return udpOut.endPacket() == 1;
}

void handlePackets() {
  if (netState != NET_UP) return;
  int size = udpIn.parsePacket();
  if (size <= 0) return;

  int len = udpIn.read(buf, sizeof(buf));
  while (udpIn.available()) udpIn.read();
  IPAddress from = udpIn.remoteIP();
  if (from == Ethernet.localIP()) return;  // pacchetti inviati dall'Arduino stesso

  Serial.print(F("Pacchetto da ")); Serial.print(from);
  Serial.print(F(" (")); Serial.print(size); Serial.println(F(" byte)"));

  if (!isMagicForPc(buf, len)) {
    ignoredCount++;
    Serial.println(F("  Ignorato: non e' per il PC"));
    showMessage(F("Pacchetto ignor."));
    blinkLed(1, 50);
    return;
  }
  if (!passwordOk(buf, len)) {
    badPwCount++;
    Serial.println(F("  Ignorato: password errata"));
    showMessage(F("Password errata"));
    blinkLed(1, 50);
    return;
  }
  if (hasWol && millis() - lastWolMs < DUPLICATE_WINDOW_MS) {
    return;  // copia dello stesso comando inviata dall'app: nessun messaggio
  }
  if (hasWol && millis() - lastWolMs < MIN_WOL_INTERVAL_MS) {
    ignoredCount++;
    Serial.println(F("  Ignorato: troppo presto"));
    showMessage(F("Attendi 30 s"));
    blinkLed(1, 50);
    return;
  }

  if (sendMagicPacket()) {
    wolCount++;
    lastWolMs = millis();
    hasWol = true;
    Serial.println(F("  Valido: PC svegliato"));
    if (BACKLIGHT_MS) backlightOn();
    page = 0;
    showStatus();
    blinkLed(3, 120);
    reportStatus("wol");
    lastPcCheck = millis() - PC_CHECK_MS + 20000UL;  // ricontrolla il PC tra 20 s
  } else {
    Serial.println(F("  ERRORE nell'invio del broadcast"));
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
  Serial.println(F("--- Relay Wake on LAN (monitoraggio remoto) ---"));

  if (REQUIRE_PASSWORD) {
    bool allZero = true;
    for (int i = 0; i < 6; i++) if (WOL_PASSWORD[i] != 0) allZero = false;
    if (allZero) {
      Serial.println(F("ATTENZIONE: imposta WOL_PASSWORD nello sketch!"));
      lcdLine(1, F("Imposta password"));
      delay(3000);
    }
  }

  delay(500);
  startNetwork();
  if (netState == NET_UP) reportStatus("boot");
}

// ------------------------------ loop --------------------------------

void loop() {
  wdt_reset();

  checkNetwork();
  handlePackets();
  checkPc();
  updateLed();

  if (netState == NET_UP && millis() - lastReport > REPORT_INTERVAL_MS) {
    reportStatus("status");
  }

  // Display: aggiorna ogni secondo, cambia pagina ogni 3 secondi
  static unsigned long lastRefresh = 0;
  if (millis() - lastRefresh > 1000UL) {
    lastRefresh = millis();
    if (millis() - lastPage > PAGE_MS) {
      lastPage = millis();
      page = (page + 1) % 3;
    }
    showTopLine();
    if ((long)(millis() - msgUntil) >= 0) showStatus();
  }

  if (BACKLIGHT_MS && digitalRead(BACKLIGHT_PIN) == HIGH &&
      millis() - backlightOnSince > BACKLIGHT_MS) {
    digitalWrite(BACKLIGHT_PIN, LOW);
  }
}
