"""
Create the lab identity provider's key pair for the sidecar.

The sidecar runs in its own container, so it cannot share an in-memory key
with the harness the way Phase 5 did. This writes:
  sidecar/keys/private.pem  read by the harness to sign tokens (never mounted
                            into a container)
  sidecar/keys/public.pem   mounted read-only into the sidecar to verify them

sidecar/keys/ is gitignored. Run from the repo root:
    python scripts/make_lab_keys.py          (keeps existing keys)
    python scripts/make_lab_keys.py --force  (replaces them)
"""
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

KEY_DIR = Path("sidecar/keys")


def main():
    private_path, public_path = KEY_DIR / "private.pem", KEY_DIR / "public.pem"
    if private_path.exists() and "--force" not in sys.argv:
        print(f"Keys already exist in {KEY_DIR}/ (use --force to replace them)")
        return
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    # P-256 is what the JWT algorithm ES256 means (RFC 7518) and is NIST-approved
    # (SP 800-186). A larger curve would mean moving the whole gateway to ES384;
    # Semgrep's rule is a stricter-policy preference, not a flaw. Reviewed.
    # nosemgrep: python.cryptography.security.insufficient-ec-key-size.insufficient-ec-key-size
    key = ec.generate_private_key(ec.SECP256R1())
    private_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    public_path.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    print(f"Wrote {private_path} and {public_path}")


if __name__ == "__main__":
    main()
