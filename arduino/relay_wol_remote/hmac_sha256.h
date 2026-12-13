// HMAC-SHA256 compatto per Arduino Uno (nessuna libreria esterna).
// La chiave e' di 32 byte e deve restare in memoria finche' l'HMAC non e' finito.

#pragma once
#include <stdint.h>
#include <stddef.h>

class HmacSha256 {
public:
  void begin(const uint8_t* key32);
  void update(const void* data, size_t len);
  void update(const char* text);
  void finish(uint8_t out[32]);

private:
  void shaInit();
  void shaUpdate(const uint8_t* data, size_t len);
  void shaFinal(uint8_t out[32]);
  void padKey(uint8_t pad);
  void block();

  uint32_t h[8];
  uint8_t buf[64];
  uint32_t total;
  uint8_t used;
  const uint8_t* key;
};

// Scrive 2*len cifre esadecimali minuscole e il terminatore.
void toHex(const uint8_t* data, uint8_t len, char* out);
// Converte 64 cifre esadecimali in 32 byte. Ritorna false se il testo non e' valido.
bool parseKey(const char* hex, uint8_t out[32]);
