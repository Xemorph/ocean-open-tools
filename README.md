# ocean-open-tools

Freies, kostenloses OBD2/UDS-Toolkit für den Fisker Ocean — als Ersatz für
die kostenpflichtigen Community-Apps (OceanLink Pro ~500 USD/Jahr, GO Loop),
aber **nur für die Teile, die ohne einen Drittanbieter-Server-Secret
funktionieren**. Siehe `DISCLAIMER.md` für die rechtliche/Scope-Abgrenzung.

Transport: vLinker FD/MC (oder PCAN) über Bluetooth-Classic-SPP bzw. seriell,
ELM327-AT-Dialekt, Protokoll 6 (ISO 15765-4:2016 CAN-FD). Alle technischen
Fakten stammen aus eigener Protokollanalyse am eigenen Fahrzeug. Dieses
Toolkit selbst betreibt **keine neue Reverse-Engineering-Arbeit** an
Binaries/Captures — es fasst bereits bekannte, eigene Befunde in nutzbarem
Code zusammen.

## Installation

```
pip install -r requirements.txt
```

## Module

| Modul | Zweck |
|---|---|
| `ecus.py` | ECU-Katalog, 39 Einträge |
| `isotp.py` | ISO-TP-Framing (Single-/Multi-Frame, Flow-Control) — reine Bytelogik |
| `uds.py` | UDS-SIDs, NRC-Tabelle, Request-Builder/Response-Parser |
| `elm.py` | ELM327-AT-Transport über Bluetooth-Classic-SPP (pyserial) |
| `dtc.py` | DTC-Decode (P/C/B/U + Statusbits) + Lookup gegen `fisker_services_dtc.sqlite` |
| `safety.py` | Schreib-Sicherheitsinterlocks (Park/Speed==0/nicht laden) vor jeder mutierenden Aktion |
| `signers/pkc_verify.py` | **Nur Verifikation** der PKC-Level-1-Signatur (eingebetteter Public Key) |
| `signers/bcm_local.py` | Lokaler ECDSA-Signer für den BCM-Fenster-Pfad (Credential kommt von der OceanRider-App) |
| `cli.py` | Dünne CLI über die obigen Funktionen |

## Was hier NICHT drin ist (bewusst)

- **Kein PKC-Signing und kein Signing-Client.** Der Private Key des
  Level-1-Schlüssels liegt nicht vor und ist unter der ECDSA/P-256-
  Härteannahme nicht aus den bekannten Signaturen ableitbar.
  `pkc_verify.py` kann nur prüfen. Dieses Toolkit enthält absichtlich keinen
  Client gegen einen bestimmten Drittanbieter-Signing-Dienst — wer PKC-
  Level-1 signieren muss, braucht einen eigenen autorisierten Weg, den
  dieses Projekt nicht mitliefert.
- **Keine Karten-Schreiboperationen** (Pairing/Löschen von Keyfobs/NFC) —
  nicht belegt, ob das ohne 0x27 geht; hier nicht implementiert, da nicht
  belegt.

## Offene Fragen

1. **Mehrframe-UDS-Requests (>7 Byte, z. B. `27 02` mit 64-Byte-Key) sind in
   `elm.py` absichtlich NICHT automatisiert** — das Flow-Control-Pacing
   (BlockSize/STmin, Mindesttakt 20,6 ms) ist in `isotp.py` als reine Logik
   vorhanden (`parse_flow_control`, `effective_separation_ns`,
   `build_frames`), aber `ElmClient.request()` sendet aktuell nur
   Single-Frame und wirft bei Mehrframe-Payloads einen klaren Fehler statt
   es falsch/halb zu implementieren. Für den BCM-Window-Sign-Vorgang muss
   das noch verdrahtet werden (Payload+Frames liegen vor, nur das
   Timing/die Flow-Control-Schleife in `elm.py` fehlt).
2. **`DtcLookup`/`decode_code()`** nutzt das ISO-14229-Standard-Bitlayout für
   den 3-Byte-DTC-Code; nur Präfix + zwei Statusbits sind am eigenen
   Fahrzeug explizit bestätigt. 1:1-Abgleich mit einer echten `19 02 FF`-
   Antwort steht noch aus.
3. **`safety.SafetyGuard.is_charging`** hat keine bekannte, zuverlässige
   Lade-Erkennungs-DID. Muss vom Aufrufer per Hook bereitgestellt werden;
   Default ist fail-safe (blockiert, wenn kein Hook übergeben wird).
4. Ob derselbe PKC-Public-Key an einem zweiten Fahrzeug auftaucht (globaler
   Flottenschlüssel vs. Pro-Fahrzeug-Schlüssel) — noch nicht getestet.

## Nicht committen

VIN, das eigene BCM-Credential (`.pem`/PKCS8) und sonstige eigene
Zugangsdaten gehören **nicht** in dieses Repo.

## Lizenz

GNU GPLv3 — siehe `LICENSE`. Forks/Derivate müssen ebenfalls offen bleiben.
