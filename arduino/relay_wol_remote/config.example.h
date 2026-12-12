// Configurazione del relay Wake on LAN.
//
// Copia questo file in "config.h" (nella stessa cartella dello sketch) e inserisci i tuoi dati.
// config.h e' escluso da git: password e token non finiscono nel repository.

#pragma once

// MAC dell'Arduino: scelto da te (gli indirizzi che iniziano con DE:AD:BE:EF sono "locali").
// Nel router associalo a un IP fisso (DHCP statico).
byte arduinoMac[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01 };

// MAC della scheda di rete del PC da accendere (Windows: ipconfig /all, "Indirizzo fisico").
const byte pcMac[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };

// IP fisso del PC nella rete di casa (serve a controllare se e' acceso).
IPAddress pcIp(192, 168, 1, 20);

// Password SecureOn (6 byte). La stessa va nell'app Wake On Lan, es. 3A:7F:12:C4:9B:E0
const bool REQUIRE_PASSWORD = true;
const byte WOL_PASSWORD[6] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

// Server di monitoraggio (nome o IP) e token condiviso con il server (RELAY_TOKEN nel file .env).
// Il token deve contenere solo lettere e numeri (massimo 40 caratteri).
const char SERVER_HOST[] = "tuo-server.example.com";
const uint16_t SERVER_PORT = 8081;
const char SERVER_PATH[] = "/api/status";
const char API_TOKEN[] = "cambiaQuestoToken123";
