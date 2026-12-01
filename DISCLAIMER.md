# Disclaimer

Dieses Toolkit dient der **eigenen Fahrzeugdiagnose/-interoperabilität** am
eigenen Fahrzeug. Es ist **kein** Ersatz für und **kein** Umgehen von
Freeskers oder einer anderen Drittanbieter-Lizenz:

- **Kein PKC-Signing.** Der PKC-Signing-Pfad (Level 1) wird **nicht**
  reproduziert und dieses Toolkit enthält keinen Client gegen einen
  bestimmten Drittanbieter-Signing-Dienst. `signers/pkc_verify.py` kann
  Signaturen nur **prüfen**, nie erzeugen. Wer tatsächlich signieren muss,
  braucht einen eigenen autorisierten Zugang, den dieses Projekt bewusst
  nicht mitliefert oder proxied — ein eigener API-Proxy für Dritte wäre ein
  eigener Vertragsbruch-/Wettbewerbsrechts-Fall und ist bewusst außerhalb
  des Scopes.
- Der BCM-Fenster-Pfad (`signers/bcm_local.py`) funktioniert nur mit einem
  **eigenen** Credential, das über die OceanRider-App beschafft wird. Dieses
  Toolkit bündelt oder reimplementiert diese Beschaffung nicht — nur das
  lokale Signieren, sobald man das Credential bereits hat.
- Schreibende/mutierende Aktionen (Reset, Window-Learning, Clear-DTC) laufen
  nur durch `safety.SafetyGuard` — Park-Gang, exakt-Null-Geschwindigkeit,
  Nicht-Laden. Diese Guards sind bewusst konservativ gehalten, um nicht
  großzügiger zu sein als bekannte Referenz-Werkzeuge.
- Keine VIN oder andere fahrzeugindividuellen Daten gehören in Code, Issues
  oder Commits dieses Toolkits.

Nutzung auf eigene Verantwortung, nur am eigenen Fahrzeug.
