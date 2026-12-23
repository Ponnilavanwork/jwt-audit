# jwt-audit
![CI](https://github.com/Ponnilavanwork/jwt-audit/actions/workflows/ci.yml/badge.svg)

CLI JSON Web Token (JWT) security auditor for authorized penetration testing, CTFs, and bug bounty labs.

## Features
- **Decode & Inspect:** Pretty-prints JWT header and payload (accepts raw tokens or `Bearer <token>`).
- **Security Checks:** Flags `alg: none`, missing `alg`, risky headers (`kid`, `jku`, `jwk`, `x5u`, `x5c`), missing/expired/long-lived `exp`, missing `iat`, and sensitive payload keys.
- **Weak HMAC Secret Testing:** Wordlist cracking for `HS256`, `HS384`, and `HS512` (`-w / --wordlist`).
- **Lab Proof-of-Concept:** Generates forged `alg:none` tokens (`--forge-none`).
- **JSON Export:** Save structured audit reports with `-o report.json`.

## Installation
    git clone https://github.com/Ponnilavanwork/jwt-audit.git
    cd jwt-audit
    python3 -m venv .venv
    source .venv/bin/activate
    pip install -e . pytest

## Usage
    # Decode and audit a token
    jwt-audit "<JWT>"

    # Test for weak HMAC secrets
    jwt-audit "<JWT>" -w wordlist.txt

    # Generate a forged alg:none token for authorized labs and export JSON
    jwt-audit "<JWT>" --forge-none -o report.json

## Testing
    python -m pytest -v

## Disclaimer
For educational use and authorized security testing only. Do not test tokens or systems without explicit permission.

## Quick Demo
Use the bundled sample wordlist to test weak HMAC secret detection locally:

    jwt-audit "<HS256_JWT>" -w examples/common-secrets.txt

## Markdown Report Export
Save findings as a Markdown report (handy for bug bounty submissions or CTF writeups):

    jwt-audit "<JWT>" -o report.md
