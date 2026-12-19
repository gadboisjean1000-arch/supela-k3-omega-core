#!/usr/bin/env bash
set -euo pipefail

echo "=== 1. Gouvernance Supela (fond_0, LC-11, LC-12, IVI-Ω) ==="
python3 ./supela_governance.py

echo ""
echo "=== 2. Suite adversariale Python (supela_verify.py) ==="
python3 ./supela_bundle_and_test.py

echo ""
echo "=== 3. Compilation Rust Release (supela-verify) ==="
cargo build --release --quiet

echo ""
echo "=== 4. Validation croisée Rust (supela-verify) ==="
python3 -c '
from pathlib import Path
from cryptography.hazmat.primitives.serialization import load_pem_private_key
import supela_bundle_and_test as t
priv = load_pem_private_key(Path("keys/supela-k3-prod-2026-01.pem").read_bytes(), password=None)
t.run_adversarial_suite(
    ["./target/release/supela-verify"],
    Path("proof-bundle.v1.json"),
    Path("keys/supela-k3-prod-2026-01.pub"),
    Path("k3_agent_gate.rego"),
    priv,
    "supela-k3-prod-2026-01",
)
'

echo ""
echo "=== TOUTES LES VÉRIFICATIONS SUPELA ONT RÉUSSI ==="
