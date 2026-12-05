#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SECRETS_DIR="$ROOT_DIR/.secrets"
mkdir -p "$SECRETS_DIR"
chmod 700 "$SECRETS_DIR"

if [[ -f "$SECRETS_DIR/ed25519_private.hex" && "${1:-}" != "--force" ]]; then
  echo "Keypair already exists at $SECRETS_DIR (pass --force to rotate)."
  echo "Public key hex: $(cat "$SECRETS_DIR/ed25519_public.hex")"
  exit 0
fi

node -e '
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" });
const spki = publicKey.export({ format: "der", type: "spki" });
// RFC 8410 Ed25519 PKCS#8 ends with 32-byte raw seed; SPKI ends with 32-byte raw public key
const privRaw = pkcs8.subarray(pkcs8.length - 32).toString("hex");
const pubRaw = spki.subarray(spki.length - 32).toString("hex");

const dir = process.argv[1];
fs.writeFileSync(path.join(dir, "ed25519_private.hex"), privRaw + "\n", { mode: 0o600 });
fs.writeFileSync(path.join(dir, "ed25519_public.hex"), pubRaw + "\n", { mode: 0o644 });
console.log("Generated Ed25519 keypair:");
console.log("  Public key hex:", pubRaw);
console.log("  Private key saved (0600):", path.join(dir, "ed25519_private.hex"));
' "$SECRETS_DIR"
