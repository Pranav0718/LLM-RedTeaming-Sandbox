"""
Check that a hash-chained audit log has not been edited, reordered, or had
records removed.

    python scripts/verify_audit_chain.py sidecar/audit/audit_log.jsonl

Exits 0 if the chain is intact, 1 if it is broken (and says where).
"""
import sys

from authz_gateway import verify_audit_chain


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    ok, line, message = verify_audit_chain(sys.argv[1])
    print(message if ok else f"BROKEN at line {line}: {message}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
