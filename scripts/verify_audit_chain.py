"""
Check that a hash-chained audit log has not been edited, reordered, or had
records removed.

    python scripts/verify_audit_chain.py sidecar/audit/audit_log.jsonl sidecar/receipts/receipts.jsonl

The second file holds the receipts kept by the sidecar's client; the log is
checked against the latest. Without it, removed newest records and a full rewrite cannot be noticed.

Exits 0 if the log is intact, 1 if it is not (and says where). It also lists
allowed calls whose outcome was never recorded. That is not tampering: the
sidecar stopped, or could not write, after letting them run.
"""
import sys

from authz_gateway import missing_outcomes, verify_audit_chain
from sidecar_client import load_receipt


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    receipt = None
    if len(sys.argv) == 3:
        receipt = load_receipt(sys.argv[2])
        if receipt is None:
            sys.exit(f"No receipt at {sys.argv[2]}: the log cannot be checked against it.")
    ok, line, message = verify_audit_chain(sys.argv[1], receipt)
    if ok:
        print(f"{message}, and it matches the receipt for record {receipt['records']}" if receipt
              else f"{message} (no receipt given, so removed newest records would not show)")
        if missing := missing_outcomes(sys.argv[1]):
            one = len(missing) == 1
            print(f"{len(missing)} allowed call{' has' if one else 's have'} no recorded outcome (record"
                  f"{'' if one else 's'} {', '.join(map(str, missing[:10]))}{', ...' if len(missing) > 10 else ''})")
    else:
        print(f"BROKEN{f' at line {line}' if line else ''}: {message}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
