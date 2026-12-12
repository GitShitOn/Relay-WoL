// Diagnostica del modulo Ethernet W5500 collegato all'Arduino Uno con i cavetti.
//
// Collegamenti (modulo -> Arduino):
//   5V   -> 5V          GND  -> GND
//   MISO -> D12         MOSI -> D11
//   SCK (o SCLK) -> D13 CS (o SCS / SS) -> D10
//   RST, INT, NC: lasciali scollegati per questo test
// Collega anche il cavo di rete al modulo. Apri il Monitor seriale a 9600 baud.
//
// Il test parla direttamente con il chip (senza la libreria Ethernet):
//   1. legge la versione del chip (un W5500 risponde sempre 0x04);
//   2. fa un reset software e legge i valori di fabbrica;
//   3. scrive e rilegge valori di prova;
//   4. legge lo stato del cavo di rete (collegato, velocita');
//   5. se tutto va bene, chiede un IP al router con la libreria Ethernet.
// I passi 1-4 si ripetono ogni 5 secondi.

#include <SPI.h>
#include <Ethernet.h>

const int W5500_CS = 10;
byte testMac[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x20, 0x26 };

SPISettings spiSlow(1000000, MSBFIRST, SPI_MODE0);  // 1 MHz: lento ma robusto con i cavetti

// Nel W5500 ogni accesso e': indirizzo (2 byte), byte di controllo, dati.
// Byte di controllo per i registri comuni: 0x00 = lettura, 0x04 = scrittura.
byte wRead(uint16_t addr) {
  SPI.beginTransaction(spiSlow);
  digitalWrite(W5500_CS, LOW);
  SPI.transfer(addr >> 8);
  SPI.transfer(addr & 0xFF);
  SPI.transfer(0x00);
  byte v = SPI.transfer(0x00);
  digitalWrite(W5500_CS, HIGH);
  SPI.endTransaction();
  return v;
}

void wWrite(uint16_t addr, byte v) {
  SPI.beginTransaction(spiSlow);
  digitalWrite(W5500_CS, LOW);
  SPI.transfer(addr >> 8);
  SPI.transfer(addr & 0xFF);
  SPI.transfer(0x04);
  SPI.transfer(v);
  digitalWrite(W5500_CS, HIGH);
  SPI.endTransaction();
}

void printHex(byte v) {
  Serial.print(F("0x"));
  if (v < 0x10) Serial.print('0');
  Serial.print(v, HEX);
}

bool runChipTest() {
  Serial.println();
  Serial.println(F("=== Test comunicazione Arduino <-> W5500 ==="));

  // 1. Versione del chip
  byte ver = wRead(0x0039);
  Serial.print(F("1) Versione chip: ")); printHex(ver); Serial.println(F(" (atteso 0x04)"));

  // 2. Reset software e valori di fabbrica
  wWrite(0x0000, 0x80);
  delay(50);
  byte mr = wRead(0x0000);
  byte rtrH = wRead(0x0019), rtrL = wRead(0x001A);
  byte rcr = wRead(0x001B);
  Serial.println(F("2) Valori di fabbrica dopo il reset (letto / atteso):"));
  Serial.print(F("   MR  ")); printHex(mr); Serial.println(F(" / 0x00"));
  Serial.print(F("   RTR ")); printHex(rtrH); Serial.print(' '); printHex(rtrL); Serial.println(F(" / 0x07 0xD0"));
  Serial.print(F("   RCR ")); printHex(rcr); Serial.println(F(" / 0x08"));
  bool defaultsOk = (ver == 0x04 && mr == 0x00 && rtrH == 0x07 && rtrL == 0xD0 && rcr == 0x08);

  // 3. Scrittura e rilettura (registro gateway, 0x0001-0x0004)
  const byte patterns[][4] = { {0xAA, 0x55, 0xF0, 0x0F}, {0x12, 0x34, 0x56, 0x78}, {0xFF, 0x00, 0xFF, 0x00} };
  int errors = 0;
  for (int p = 0; p < 3; p++) {
    for (int i = 0; i < 4; i++) wWrite(0x0001 + i, patterns[p][i]);
    for (int i = 0; i < 4; i++)
      if (wRead(0x0001 + i) != patterns[p][i]) errors++;
  }
  for (int i = 0; i < 4; i++) wWrite(0x0001 + i, 0x00);
  Serial.print(F("3) Scrittura/rilettura: ")); Serial.print(12 - errors); Serial.println(F(" su 12 corrette"));

  // 4. Stato del cavo di rete (registro PHYCFGR, 0x002E)
  // Dopo il reset il chip impiega qualche secondo a ristabilire il collegamento:
  // aspettiamo fino a 5 secondi.
  byte phy = 0;
  unsigned long t0 = millis();
  while (millis() - t0 < 5000UL) {
    phy = wRead(0x002E);
    if (phy & 0x01) break;
    delay(100);
  }
  Serial.print(F("4) Cavo di rete: "));
  if (phy & 0x01) {
    Serial.print(F("collegato, "));
    Serial.print((phy & 0x02) ? F("100 Mbit/s, ") : F("10 Mbit/s, "));
    Serial.println((phy & 0x04) ? F("full duplex") : F("half duplex"));
  } else {
    Serial.println(F("NON collegato dopo 5 s (controlla il cavo e il router)"));
  }

  // Esito
  Serial.print(F("ESITO: "));
  if (defaultsOk && errors == 0) {
    Serial.println(F("OK, Arduino e W5500 comunicano correttamente."));
    return true;
  }
  if (ver == 0xFF && mr == 0xFF) {
    Serial.println(F("legge sempre 0xFF: il chip non risponde."));
    Serial.println(F("   -> Controlla MISO (D12), alimentazione 5V/GND e CS (D10)."));
  } else if (ver == 0x00 && rtrH == 0x00 && rcr == 0x00) {
    Serial.println(F("legge sempre 0x00: il chip non risponde."));
    Serial.println(F("   -> Controlla CS (D10), SCK (D13), MOSI (D11) e l'alimentazione."));
  } else {
    Serial.println(F("valori instabili o sbagliati: contatto incerto."));
    Serial.println(F("   -> Ricontrolla i cavetti, soprattutto MISO, MOSI e SCK; usane di piu' corti."));
  }
  return false;
}

void setup() {
  Serial.begin(9600);
  delay(1500);
  Serial.println(F("Diagnostica modulo W5500 - Monitor seriale a 9600 baud"));

  pinMode(W5500_CS, OUTPUT);
  digitalWrite(W5500_CS, HIGH);
  SPI.begin();
  delay(500);  // tempo di avvio del chip

  if (runChipTest()) {
    Serial.println();
    Serial.println(F("5) Richiesta IP al router (DHCP, max 15 s)..."));
    Ethernet.init(W5500_CS);
    if (Ethernet.begin(testMac, 15000UL, 4000UL)) {
      Serial.print(F("   Chip riconosciuto dalla libreria: "));
      Serial.println(Ethernet.hardwareStatus() == EthernetW5500 ? F("W5500") : F("altro"));
      Serial.print(F("   IP ottenuto: "));
      Serial.println(Ethernet.localIP());
      Serial.println(F("   Tutto funziona: puoi ricollegare display, LED e pulsanti."));
    } else {
      Serial.println(F("   Nessun IP: il chip funziona, ma controlla cavo di rete e router."));
    }
  }
  Serial.println();
  Serial.println(F("Ripeto i test 1-4 ogni 5 secondi."));
}

void loop() {
  delay(5000);
  runChipTest();
}
