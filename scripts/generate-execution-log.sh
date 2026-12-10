#!/usr/bin/env bash
# Runs every example and writes the complete, unedited output to EXECUTION.md.
# Usage: npm run report
set -uo pipefail
cd "$(dirname "$0")/.."
out=EXECUTION.md

scripts=(
  "check-env|src/check-env.ts|Checks that this Node.js/OpenSSL build has every algorithm used below."
  "ex:kex|src/examples/01-key-exchange.ts|Key exchange: real public keys, ciphertexts and shared secrets for X25519, ML-KEM and hybrid."
  "ex:sign|src/examples/02-signatures.ts|Signatures: real keys and signatures for one webhook payload, plus a tampered copy."
  "ex:jwt|src/examples/03-jwt.ts|JWT: the tokens each algorithm issues, what the API gets back, and an ES256 -> ML-DSA migration."
  "ex:encrypt|src/examples/04-hybrid-encryption.ts|Encrypt-to-recipient: plaintext -> stored envelope -> decrypted plaintext for each KEM."
  "ex:tls|src/examples/05-tls.ts|HTTPS: one real request per client, negotiated key exchange and handshake bytes."
)

{
  echo "# Execution log"
  echo
  echo "Complete, unedited output of every example in this repo. Regenerate with \`npm run report\`."
  echo
  echo "- **Date:** $(date -u '+%Y-%m-%d %H:%M UTC')"
  echo "- **Node.js:** $(node -v)"
  echo "- **OpenSSL:** $(node -p process.versions.openssl)"
  echo "- **Platform:** $(uname -sr), $(node -p 'require("os").cpus()[0].model')"
  echo "- **Commit:** $(git rev-parse --short HEAD)$([ -z "$(git status --porcelain -- src scripts package.json)" ] || echo ' + uncommitted changes')"
  echo
  echo "How to read it:"
  echo
  echo "- Keys, secrets and signatures are freshly generated on every run, so the hex/base64 values change each time."
  echo "- Values longer than 48 bytes are shortened to \`first bytes…last bytes  (total size)\`."
  echo "- Benchmarks are single-core micro-benchmarks and vary between runs. Sizes and ✔ checks don't."
  echo
  echo "## Contents"
  echo
  for entry in "${scripts[@]}"; do
    IFS='|' read -r name _ _ <<<"$entry"
    anchor=$(echo "npm run $name" | tr 'A-Z' 'a-z' | sed 's/[^a-z0-9 -]//g; s/ /-/g')
    echo "- [\`npm run $name\`](#$anchor)"
  done
  echo
  for entry in "${scripts[@]}"; do
    IFS='|' read -r name file desc <<<"$entry"
    echo "## \`npm run $name\`"
    echo
    echo "$desc Source: [$file]($file)"
    echo
    echo '```text'
    npm run -s "$name" 2>&1
    code=$?
    echo '```'
    echo
    echo "Exit code: \`$code\`"
    echo
  done
} > "$out"

echo "Wrote $out ($(grep -c '^ *✔ ' "$out") checks passed, $(grep -c 'Exit code: `0`' "$out")/${#scripts[@]} scripts exited 0)"
