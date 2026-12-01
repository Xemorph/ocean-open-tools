"""Minimale CLI — dünne Wrapper um die Bibliotheksfunktionen, keine eigene Logik.

Beispiele:
  python -m ocean_open_tools.cli dtc-scan --port COM5 --ecu BMS VCU
  python -m ocean_open_tools.cli read-did --port COM5 --ecu ESP --did 0xEFF7
  python -m ocean_open_tools.cli verify-pkc --seed <32hex> --sig <128hex>
  python -m ocean_open_tools.cli bcm-sign --pkcs8 key.der --seed <32hex>
"""

from __future__ import annotations

import argparse
import sys

from . import dtc as dtc_mod
from . import ecus
from . import uds
from .elm import ElmClient
from .signers.bcm_local import sign_seed
from .signers.pkc_verify import verify as pkc_verify


def _hex(s: str) -> bytes:
    return bytes.fromhex(s.replace(" ", "").removeprefix("0x").removeprefix("0X"))


def cmd_dtc_scan(args: argparse.Namespace) -> int:
    elm = ElmClient(args.port)
    elm.setup()
    lookup = dtc_mod.DtcLookup(args.db) if args.db or dtc_mod.DtcLookup.DEFAULT_DB.exists() else None
    for name in args.ecu:
        resp = elm.request(name, uds.req_read_dtc_by_status_mask())
        for rec in uds.parse_dtc_report(resp):
            d = dtc_mod.decode(rec)
            desc = lookup.describe(d.code) if lookup else None
            print(f"{name}: {d.code} status={d.status:#04x} flags={d.flags} "
                  f"{desc['description'] if desc else ''}")
    elm.close()
    return 0


def cmd_read_did(args: argparse.Namespace) -> int:
    elm = ElmClient(args.port)
    elm.setup()
    did = int(args.did, 16) if args.did.lower().startswith("0x") else int(args.did)
    resp = elm.request(args.ecu, uds.req_read_did(did))
    data = uds.parse_read_did(resp, did)
    print(data.hex().upper())
    elm.close()
    return 0


def cmd_verify_pkc(args: argparse.Namespace) -> int:
    ok = pkc_verify(_hex(args.seed), _hex(args.sig))
    print("GUELTIG" if ok else "UNGUELTIG")
    return 0 if ok else 1


def cmd_bcm_sign(args: argparse.Namespace) -> int:
    pkcs8 = open(args.pkcs8, "rb").read()
    key = sign_seed(pkcs8, _hex(args.seed))
    print(key.hex().upper())
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="ocean-open-tools")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("dtc-scan")
    p.add_argument("--port", required=True)
    p.add_argument("--ecu", nargs="+", required=True, choices=[e.name for e in ecus.ALL])
    p.add_argument("--db", default=None)
    p.set_defaults(func=cmd_dtc_scan)

    p = sub.add_parser("read-did")
    p.add_argument("--port", required=True)
    p.add_argument("--ecu", required=True)
    p.add_argument("--did", required=True)
    p.set_defaults(func=cmd_read_did)

    p = sub.add_parser("verify-pkc")
    p.add_argument("--seed", required=True)
    p.add_argument("--sig", required=True)
    p.set_defaults(func=cmd_verify_pkc)

    p = sub.add_parser("bcm-sign")
    p.add_argument("--pkcs8", required=True, help="Pfad zu box.private (DER, PKCS8)")
    p.add_argument("--seed", required=True)
    p.set_defaults(func=cmd_bcm_sign)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
