#!/usr/bin/env python3
"""
supela_bundle_and_test.py — Génération de clés Ed25519, construction de proof-bundle.v1.json
et harnais de validation adversariale (codes de sortie attendus : 0, 1, 1, 1, 2).
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from blake3 import blake3
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def hash_file_blake3(path: Path) -> str:
    h = blake3()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_merkle_tree(leaves_hex: list[str]) -> tuple[str, list[list[bytes]]]:
    """Construit un arbre de Merkle BLAKE3 (duplication de la dernière feuille si impair)."""
    if not leaves_hex:
        raise ValueError("Aucune feuille pour l'arbre de Merkle")
    levels: list[list[bytes]] = [[bytes.fromhex(h) for h in leaves_hex]]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        if len(cur) % 2 == 1:
            cur = cur + [cur[-1]]
        nxt = [blake3(cur[i] + cur[i + 1]).digest() for i in range(0, len(cur), 2)]
        levels.append(nxt)
    return levels[-1][0].hex(), levels


def merkle_proof(levels: list[list[bytes]], leaf_index: int) -> list[str]:
    siblings: list[str] = []
    idx = leaf_index
    for level in levels[:-1]:
        nodes = level if len(level) % 2 == 0 else level + [level[-1]]
        sib_idx = idx + 1 if idx % 2 == 0 else idx - 1
        siblings.append(nodes[sib_idx].hex())
        idx //= 2
    return siblings


def generate_ed25519_keys(keys_dir: Path, key_id: str) -> tuple[Ed25519PrivateKey, Path]:
    keys_dir.mkdir(parents=True, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    pub_path = keys_dir / f"{key_id}.pub"
    priv_path = keys_dir / f"{key_id}.pem"

    priv_path.write_bytes(
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    pub_path.write_bytes(
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return priv, pub_path


def create_signed_bundle(
    worm_path: Path,
    policy_path: Path,
    priv_key: Ed25519PrivateKey,
    key_id: str,
    out_bundle: Path,
) -> None:
    lines = [json.loads(l) for l in worm_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    leaves = [rec["entry_hash"] for rec in lines]
    root_hex, levels = build_merkle_tree(leaves)
    target_idx = len(leaves) - 1
    last_rec = lines[target_idx]

    unsigned_bundle: dict[str, Any] = {
        "schema": "supela.proof.v1",
        "seq": last_rec["seq"],
        "prev_root_blake3": last_rec["prev_hash"],
        "state_root_blake3": root_hex,
        "payload_blake3": last_rec["entry_hash"],
        "merkle_inclusion": {
            "leaf_index": target_idx,
            "siblings": merkle_proof(levels, target_idx),
        },
        "policy": {
            "engine": "opa",
            "bundle_blake3": hash_file_blake3(policy_path),
            "decision": "allow",
            "input_blake3": blake3(canonical_json_bytes(last_rec["payload"])).hexdigest(),
        },
    }

    sig_hex = priv_key.sign(canonical_json_bytes(unsigned_bundle)).hex()
    signed_bundle = {
        **unsigned_bundle,
        "signature": {"alg": "Ed25519", "key_id": key_id, "sig_hex": sig_hex},
    }
    out_bundle.write_text(json.dumps(signed_bundle, indent=2, ensure_ascii=False), encoding="utf-8")


def run_verifier(cmd_prefix: list[str], bundle: Path, pubkey: Path, policy: Path) -> tuple[int, str]:
    proc = subprocess.run(
        [*cmd_prefix, "--bundle", str(bundle), "--pubkey", str(pubkey), "--policy", str(policy)],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, (proc.stdout + proc.stderr).strip()


def run_adversarial_suite(
    verifier_cmd: list[str],
    bundle: Path,
    pubkey: Path,
    policy: Path,
    priv_key: Ed25519PrivateKey,
    key_id: str,
) -> None:
    tmp = Path(tempfile.mkdtemp(prefix="supela_adv_"))
    try:
        # Test 1 : Nominal (attendu 0)
        code, out = run_verifier(verifier_cmd, bundle, pubkey, policy)
        assert code == 0, f"[FAIL T1 Nominal] attendu=0 reçu={code} ({out})"
        print(f"[PASS T1 Nominal]      code={code} | {out}")

        # Test 2 : Dérive Rego INV-ND-04 (attendu 1)
        tampered_rego = tmp / "tampered.rego"
        tampered_rego.write_text(policy.read_text(encoding="utf-8") + "\n# tamper\n", encoding="utf-8")
        code, out = run_verifier(verifier_cmd, bundle, pubkey, tampered_rego)
        assert code == 1, f"[FAIL T2 Rego Tamper] attendu=1 reçu={code} ({out})"
        print(f"[PASS T2 Rego Tamper]  code={code} | {out}")

        # Test 3 : Signature Ed25519 falsifiée (attendu 1)
        bad_sig_bundle = tmp / "bad_sig.json"
        b_data = json.loads(bundle.read_text(encoding="utf-8"))
        b_data["seq"] += 1  # mutation sans re-signature
        bad_sig_bundle.write_text(json.dumps(b_data), encoding="utf-8")
        code, out = run_verifier(verifier_cmd, bad_sig_bundle, pubkey, policy)
        assert code == 1, f"[FAIL T3 Bad Sig] attendu=1 reçu={code} ({out})"
        print(f"[PASS T3 Bad Sig]      code={code} | {out}")

        # Test 4 : Merkle cassé (re-signé avec mauvaise racine -> attendu 1)
        bad_merkle_bundle = tmp / "bad_merkle.json"
        b_data = json.loads(bundle.read_text(encoding="utf-8"))
        b_data["state_root_blake3"] = "f" * 64
        unsigned_bad = {k: v for k, v in b_data.items() if k != "signature"}
        b_data["signature"] = {
            "alg": "Ed25519",
            "key_id": key_id,
            "sig_hex": priv_key.sign(canonical_json_bytes(unsigned_bad)).hex(),
        }
        bad_merkle_bundle.write_text(json.dumps(b_data), encoding="utf-8")
        code, out = run_verifier(verifier_cmd, bad_merkle_bundle, pubkey, policy)
        assert code == 1, f"[FAIL T4 Bad Merkle] attendu=1 reçu={code} ({out})"
        print(f"[PASS T4 Bad Merkle]   code={code} | {out}")

        # Test 5 : Ressource absente -> fail-closed INCONNU (attendu 2)
        code, out = run_verifier(verifier_cmd, tmp / "absent.json", pubkey, policy)
        assert code == 2, f"[FAIL T5 Missing] attendu=2 reçu={code} ({out})"
        print(f"[PASS T5 Fail-Closed]  code={code} | {out}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    worm = Path("./worm_ledger.jsonl")
    policy = Path("./k3_agent_gate.rego")
    bundle = Path("./proof-bundle.v1.json")
    key_id = "supela-k3-prod-2026-01"

    if not worm.exists():
        sample = {"seq": 1, "prev_hash": "0" * 64, "ts_monotonic_ns": 1, "kind": "INIT", "payload": {"ok": True}}
        sample["entry_hash"] = blake3(canonical_json_bytes(sample)).hexdigest()
        worm.write_text(json.dumps(sample) + "\n", encoding="utf-8")

    priv_key, pub_path = generate_ed25519_keys(Path("./keys"), key_id)
    create_signed_bundle(worm, policy, priv_key, key_id, bundle)

    verifier = [sys.executable, "./supela_verify.py"]
    run_adversarial_suite(verifier, bundle, pub_path, policy, priv_key, key_id)
