// Configurazione del relay Wake on LAN.
//
// Copia questo file in "config.h" (nella stessa cartella dello sketch) e inserisci i tuoi dati.
// config.h e' escluso da git: la chiave segreta non finisce nel repository.

#pragma once

// MAC dell'Arduino: scelto da te (gli indirizzi che iniziano con DE:AD:BE:EF sono "locali").
// Nel router associalo a un IP fisso (DHCP statico).
byte arduinoMac[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01 };

// MAC della scheda di rete del PC da accendere (Windows: ipconfig /all, "Indirizzo fisico").
const byte pcMac[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };

// IP fisso del PC nella rete di casa (serve a controllare se e' acceso).
IPAddress pcIp(192, 168, 1, 20);

// Server (nome o IP) a cui l'Arduino chiede ogni pochi secondi se deve accendere il PC.
const char SERVER_HOST[] = "tuo-server.example.com";
const uint16_t SERVER_PORT = 8081;
const char SERVER_PATH[] = "/api/poll";

// Chiave segreta condivisa con il server (RELAY_KEY nel file .env): 64 cifre esadecimali.
// Generala sul server con:  openssl rand -hex 32
// Firma ogni messaggio tra Arduino e server: senza la chiave nessuno puo' accendere il PC
// o falsare lo stato, e i messaggi intercettati non si possono riusare.
const char RELAY_KEY[] PROGMEM = "0000000000000000000000000000000000000000000000000000000000000000";
