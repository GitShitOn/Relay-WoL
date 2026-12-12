// Test dei pin D10-D13 e dell'SPI dell'Arduino Uno, SENZA shield.
//
// Serve un solo cavetto maschio-maschio (jumper) del kit.
// Apri il Monitor seriale a 9600 baud e segui le istruzioni.
//
// Test 1: cavetto tra D11 e D12
//   - SPI in "loopback": l'Arduino invia dei byte su D11 (MOSI) e li deve
//     ricevere identici su D12 (MISO). Verifica il modulo SPI del chip.
//   - D11 e D12 come uscita e come ingresso.
// Test 2: cavetto tra D10 e D13
//   - D10 e D13 come uscita e come ingresso (D13 e' anche il clock SPI).
//
// In ogni momento al massimo UNO dei due pin collegati e' un'uscita:
// il test non puo' creare cortocircuiti.
// Sull'Uno i pin ICSP sono collegati direttamente a D11, D12 e D13:
// se questo test passa, anche l'ICSP dell'Arduino e' a posto.

#include <SPI.h>

void allInputs() {
  for (int p = 10; p <= 13; p++) pinMode(p, INPUT);
}

// Il pin 'out' pilota, il pin 'in' legge. Ritorna true se il collegamento funziona.
bool testDirection(int out, int in) {
  int okLow = 0, okHigh = 0;
  for (int i = 0; i < 10; i++) {
    // LOW: l'ingresso ha il pull-up interno, quindi leggere LOW prova che l'uscita tira giu'
    pinMode(in, INPUT_PULLUP);
    pinMode(out, OUTPUT);
    digitalWrite(out, LOW);
    delay(2);
    if (digitalRead(in) == LOW) okLow++;
    // HIGH: ingresso senza pull-up, deve seguire l'uscita
    pinMode(in, INPUT);
    digitalWrite(out, HIGH);
    delay(2);
    if (digitalRead(in) == HIGH) okHigh++;
  }
  allInputs();
  bool ok = (okLow == 10 && okHigh == 10);
  Serial.print(F("   D")); Serial.print(out);
  Serial.print(F(" uscita -> D")); Serial.print(in);
  Serial.print(F(" ingresso: LOW ")); Serial.print(okLow);
  Serial.print(F("/10, HIGH ")); Serial.print(okHigh);
  Serial.print(F("/10  "));
  Serial.println(ok ? F("OK") : F("ERRORE"));
  return ok;
}

bool spiLoopback() {
  const byte patterns[] = { 0x00, 0xFF, 0xAA, 0x55, 0x0F, 0xF0, 0x5A, 0xA5, 0x01, 0x80 };
  int ok = 0;
  SPI.begin();  // D10 e D13 diventano uscite, D11 uscita (MOSI), D12 ingresso (MISO)
  SPI.beginTransaction(SPISettings(1000000, MSBFIRST, SPI_MODE0));
  for (byte i = 0; i < sizeof(patterns); i++) {
    byte r = SPI.transfer(patterns[i]);
    if (r == patterns[i]) ok++;
    else {
      Serial.print(F("   inviato 0x")); Serial.print(patterns[i], HEX);
      Serial.print(F(", ricevuto 0x")); Serial.println(r, HEX);
    }
  }
  SPI.endTransaction();
  SPI.end();
  allInputs();
  Serial.print(F("   SPI loopback D11 -> D12: "));
  Serial.print(ok);
  Serial.print(F("/"));
  Serial.print(sizeof(patterns));
  Serial.println(ok == (int)sizeof(patterns) ? F(" corretti  OK") : F(" corretti  ERRORE"));
  return ok == (int)sizeof(patterns);
}

void printMenu() {
  Serial.println();
  Serial.println(F("Scegli il test (scrivi il numero e premi Invio):"));
  Serial.println(F("  1 = cavetto tra D11 e D12 (SPI + pin 11 e 12)"));
  Serial.println(F("  2 = cavetto tra D10 e D13 (pin 10 e 13)"));
  Serial.println(F("Stacca e sposta il cavetto SOLO prima di scegliere il test."));
}

void setup() {
  allInputs();
  Serial.begin(9600);
  delay(1000);
  Serial.println(F("=== Test pin D10-D13 e SPI dell'Arduino (shield staccato) ==="));
  printMenu();
}

void loop() {
  if (!Serial.available()) return;
  char c = Serial.read();
  if (c == '1') {
    Serial.println();
    Serial.println(F("TEST 1 - cavetto D11 <-> D12"));
    bool a = spiLoopback();
    bool b = testDirection(11, 12);
    bool d = testDirection(12, 11);
    Serial.println((a && b && d) ? F("RISULTATO TEST 1: D11, D12 e SPI funzionano")
                                 : F("RISULTATO TEST 1: problema su D11/D12 o sul cavetto"));
    printMenu();
  } else if (c == '2') {
    Serial.println();
    Serial.println(F("TEST 2 - cavetto D10 <-> D13"));
    bool a = testDirection(10, 13);
    bool b = testDirection(13, 10);
    Serial.println((a && b) ? F("RISULTATO TEST 2: D10 e D13 funzionano")
                            : F("RISULTATO TEST 2: problema su D10/D13 o sul cavetto"));
    printMenu();
  }
}
