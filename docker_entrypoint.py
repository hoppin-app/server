#!/usr/bin/env python3
"""Verify the provisioned identity before starting the container."""

import base64
import hashlib
import hmac
import json
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from bootstrap import b64d, public_key_b64


def verify_identity(identity_path: str, expected_key: str,
                    cert_path: str, expected_pin: str) -> None:
    if not expected_key or not expected_pin:
        raise SystemExit("HOPPIN_EXPECTED_SERVER_KEY and HOPPIN_EXPECTED_TLS_SPKI are required")
    try:
        with open(identity_path, "r", encoding="ascii") as fh:
            seed = b64d(fh.read().strip())
        if seed is None or len(seed) != 32:
            raise ValueError("invalid server identity key")
        key = Ed25519PrivateKey.from_private_bytes(seed)
        with open(cert_path, "rb") as fh:
            cert = x509.load_pem_x509_certificate(fh.read())
    except (OSError, UnicodeError, ValueError) as exc:
        raise SystemExit("cannot read the provisioned identity or TLS certificate: %s" % exc) from exc

    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    pin = base64.b64encode(hashlib.sha256(spki).digest()).decode("ascii")
    if not hmac.compare_digest(public_key_b64(key).encode(), expected_key.encode()):
        raise SystemExit("server identity does not match HOPPIN_EXPECTED_SERVER_KEY")
    if not hmac.compare_digest(pin.encode(), expected_pin.encode()):
        raise SystemExit("TLS certificate does not match HOPPIN_EXPECTED_TLS_SPKI")


def verify_state(path: str, allow_new: bool) -> None:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            state = json.load(fh)
    except FileNotFoundError as exc:
        if allow_new:
            return
        raise SystemExit("state file is missing; restore it or explicitly allow a new installation") from exc
    except (OSError, UnicodeError, ValueError) as exc:
        raise SystemExit("cannot read the server state: %s" % exc) from exc
    if not isinstance(state, dict):
        raise SystemExit("server state must be a JSON object")


def main() -> None:
    verify_identity(
        os.environ["HOPPIN_IDENTITY_KEY"],
        os.environ.get("HOPPIN_EXPECTED_SERVER_KEY", "").strip(),
        os.environ["HOPPIN_TLS_CERT"],
        os.environ.get("HOPPIN_EXPECTED_TLS_SPKI", "").strip(),
    )
    verify_state(os.environ["HOPPIN_STATE"], os.environ.get("HOPPIN_ALLOW_NEW_STATE") == "1")
    server = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bootstrap.py")
    os.execv(sys.executable, [sys.executable, server])


if __name__ == "__main__":
    main()
