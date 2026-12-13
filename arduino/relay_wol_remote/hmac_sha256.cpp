#include "hmac_sha256.h"
#include <string.h>

#ifdef __AVR__
#include <avr/pgmspace.h>
#define K_READ(i) pgm_read_dword(&K[i])
#else
#define PROGMEM
#define K_READ(i) K[i]
#endif

static const uint32_t K[64] PROGMEM = {
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static inline uint32_t ror(uint32_t x, uint8_t n) { return (x >> n) | (x << (32 - n)); }

void HmacSha256::shaInit() {
  static const uint32_t init[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
  memcpy(h, init, sizeof(h));
  total = 0;
  used = 0;
}

void HmacSha256::block() {
  uint32_t w[16];
  for (uint8_t i = 0; i < 16; i++)
    w[i] = ((uint32_t)buf[4 * i] << 24) | ((uint32_t)buf[4 * i + 1] << 16) |
           ((uint32_t)buf[4 * i + 2] << 8) | buf[4 * i + 3];
  uint32_t s[8];
  memcpy(s, h, sizeof(s));
  for (uint8_t i = 0; i < 64; i++) {
    if (i >= 16) {
      uint32_t a = w[(i + 1) & 15], b = w[(i + 14) & 15];
      w[i & 15] += (ror(a, 7) ^ ror(a, 18) ^ (a >> 3)) + (ror(b, 17) ^ ror(b, 19) ^ (b >> 10)) +
                   w[(i + 9) & 15];
    }
    uint32_t e = s[4];
    uint32_t t1 = s[7] + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((e & s[5]) ^ (~e & s[6])) +
                  K_READ(i) + w[i & 15];
    uint32_t a = s[0];
    uint32_t t2 = (ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & s[1]) ^ (a & s[2]) ^ (s[1] & s[2]));
    memmove(s + 1, s, 7 * sizeof(uint32_t));
    s[4] += t1;
    s[0] = t1 + t2;
  }
  for (uint8_t i = 0; i < 8; i++) h[i] += s[i];
}

void HmacSha256::shaUpdate(const uint8_t* data, size_t len) {
  while (len--) {
    buf[used++] = *data++;
    total++;
    if (used == 64) {
      block();
      used = 0;
    }
  }
}

void HmacSha256::shaFinal(uint8_t out[32]) {
  uint32_t bits = total * 8;  // i messaggi sono corti: bastano 32 bit
  uint8_t one = 0x80, zero = 0;
  shaUpdate(&one, 1);
  while (used != 56) shaUpdate(&zero, 1);
  for (uint8_t i = 0; i < 4; i++) shaUpdate(&zero, 1);
  for (int8_t i = 3; i >= 0; i--) {
    uint8_t b = bits >> (8 * i);
    shaUpdate(&b, 1);
  }
  for (uint8_t i = 0; i < 32; i++) out[i] = h[i >> 2] >> (24 - 8 * (i & 3));
}

void HmacSha256::padKey(uint8_t pad) {
  for (uint8_t i = 0; i < 64; i++) {
    uint8_t b = (i < 32 ? key[i] : 0) ^ pad;
    shaUpdate(&b, 1);
  }
}

void HmacSha256::begin(const uint8_t* key32) {
  key = key32;
  shaInit();
  padKey(0x36);
}

void HmacSha256::update(const void* data, size_t len) { shaUpdate((const uint8_t*)data, len); }

void HmacSha256::update(const char* text) { shaUpdate((const uint8_t*)text, strlen(text)); }

void HmacSha256::finish(uint8_t out[32]) {
  uint8_t inner[32];
  shaFinal(inner);
  shaInit();
  padKey(0x5c);
  shaUpdate(inner, 32);
  shaFinal(out);
}

void toHex(const uint8_t* data, uint8_t len, char* out) {
  static const char digits[] = "0123456789abcdef";
  for (uint8_t i = 0; i < len; i++) {
    *out++ = digits[data[i] >> 4];
    *out++ = digits[data[i] & 15];
  }
  *out = 0;
}

static int8_t hexValue(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool parseKey(const char* hex, uint8_t out[32]) {
  if (strlen(hex) != 64) return false;
  for (uint8_t i = 0; i < 32; i++) {
    int8_t hi = hexValue(hex[2 * i]), lo = hexValue(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = (hi << 4) | lo;
  }
  return true;
}
