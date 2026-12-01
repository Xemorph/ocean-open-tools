"""Signer-Backends für UDS 0x27 (SecurityAccess).

Zwei getrennte Module, weil die beiden abgedeckten Level technisch/rechtlich
verschieden sind:
- pkc_verify.py  — NUR Verifikation des PKC-Public-Keys (Level 1). Kein Signieren.
- bcm_local.py   — lokaler ECDSA-Signer für den BCM-Fenster-Pfad (eigenes
                    0x27-Schema), sobald ein eigenes, über die OceanRider-App
                    beschafftes Credential vorliegt.

PKC-Level-1-Signing selbst ist bewusst NICHT enthalten — das Toolkit liefert
keinen Client gegen einen bestimmten Drittanbieter-Signing-Dienst. Wer das
braucht, muss einen eigenen autorisierten Weg nutzen, der hier nicht
mitgeliefert wird (s. DISCLAIMER.md).
"""
