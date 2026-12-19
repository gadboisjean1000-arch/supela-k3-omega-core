$ErrorActionPreference = "Stop"

Write-Host "=== 1. Gouvernance Supela (fond_0, LC-11, LC-12, IVI-Omega) ==="
python .\supela_governance.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "=== 2. Suite adversariale Python (supela_verify.py) ==="
python .\supela_bundle_and_test.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "=== 3. Compilation Rust Release (supela-verify) ==="
cargo build --release --quiet
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "=== 4. Validation croisee Rust (supela-verify.exe) ==="
python -c @'
from pathlib import Path
from cryptography.hazmat.primitives.serialization import load_pem_private_key
import supela_bundle_and_test as t
priv = load_pem_private_key(Path("keys/supela-k3-prod-2026-01.pem").read_bytes(), password=None)
t.run_adversarial_suite(
    ["./target/release/supela-verify.exe"],
    Path("proof-bundle.v1.json"),
    Path("keys/supela-k3-prod-2026-01.pub"),
    Path("k3_agent_gate.rego"),
    priv,
    "supela-k3-prod-2026-01",
)
'@
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "=== TOUTES LES VERIFICATIONS SUPELA ONT REUSSI ==="
