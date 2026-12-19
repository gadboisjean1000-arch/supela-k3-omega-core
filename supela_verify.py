#!/usr/bin/env python3
"""
supela_verify.py — Vérificateur CLI hors-ligne pour paquets de preuve Supela v1.
Codes de sortie :
  0 : VALIDE
  1 : INVALIDE / FALSIFIÉ
  2 : INCONNU (erreur d'environnement, fichier absent, schéma non supporté)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from blake3 import blake3
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

EXIT_VALID = 0
EXIT_INVALID = 1
EXIT_UNKNOWN = 2
SUPPORTED_SCHEMA = "supela.proof.v1"
FOND_0_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def verify_fond_0() -> bool:
    """Étalon d'opposabilité : vérifie que sha256(b'') == fond_0."""
    return hashlib.sha256(b"").hexdigest() == FOND_0_SHA256


def canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    """Sérialisation JSON déterministe (RFC 8785 / clés triées sans espaces)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def hash_file_blake3(path: Path) -> str:
    h = blake3()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_merkle_inclusion(leaf_hex: str, leaf_index: int, siblings: list[str], expected_root: str) -> bool:
    """Reconstruit la racine Merkle BLAKE3 à partir de la feuille et des frères."""
    try:
        current = bytes.fromhex(leaf_hex)
        idx = leaf_index
        for sib_hex in siblings:
            sib = bytes.fromhex(sib_hex)
            if idx % 2 == 0:
                current = blake3(current + sib).digest()
            else:
                current = blake3(sib + current).digest()
            idx //= 2
        return current.hex() == expected_root
    except ValueError:
        return False


def verify_bundle(bundle_path: Path, pubkey_path: Path, policy_path: Path) -> tuple[int, str]:
    # 0. Étalon fond_0 (fail-closed -> INCONNU si l'instrument de hachage échoue)
    if not verify_fond_0():
        return EXIT_UNKNOWN, "INCONNU: échec étalon fond_0 (sha256(b'') != attendu)"

    # 1. Chargement fail-closed -> INCONNU (2) si ressource absente
    for p in (bundle_path, pubkey_path, policy_path):
        if not p.is_file():
            return EXIT_UNKNOWN, f"INCONNU: fichier introuvable: {p}"

    try:
        bundle: dict[str, Any] = json.loads(bundle_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return EXIT_UNKNOWN, f"INCONNU: bundle illisible: {exc}"

    if bundle.get("schema") != SUPPORTED_SCHEMA:
        return EXIT_UNKNOWN, f"INCONNU: schéma non supporté: {bundle.get('schema')}"

    try:
        pub = load_pem_public_key(pubkey_path.read_bytes())
        if not isinstance(pub, Ed25519PublicKey):
            return EXIT_UNKNOWN, "INCONNU: la clé publique n'est pas Ed25519"
    except Exception as exc:
        return EXIT_UNKNOWN, f"INCONNU: clé publique illisible: {exc}"

    # 2. Vérification INV-ND-04 : empreinte BLAKE3 du fichier Rego
    actual_policy_hash = hash_file_blake3(policy_path)
    claimed_policy_hash = bundle.get("policy", {}).get("bundle_blake3")
    if actual_policy_hash != claimed_policy_hash:
        return EXIT_INVALID, (
            f"INVALIDE: dérive politique Rego (attendu={claimed_policy_hash}, réel={actual_policy_hash})"
        )

    # 3. Vérification signature Ed25519 sur le payload canonique (sans le bloc signature)
    sig_block = bundle.get("signature")
    if not isinstance(sig_block, dict) or sig_block.get("alg") != "Ed25519":
        return EXIT_INVALID, "INVALIDE: bloc signature manquant ou algorithme non Ed25519"

    unsigned_payload = {k: v for k, v in bundle.items() if k != "signature"}
    try:
        sig_bytes = bytes.fromhex(sig_block["sig_hex"])
        pub.verify(sig_bytes, canonical_json_bytes(unsigned_payload))
    except (KeyError, ValueError, InvalidSignature):
        return EXIT_INVALID, "INVALIDE: signature Ed25519 rejetée"

    # 4. Vérification preuve d'inclusion Merkle
    merkle = bundle.get("merkle_inclusion", {})
    ok_merkle = verify_merkle_inclusion(
        leaf_hex=str(bundle.get("payload_blake3", "")),
        leaf_index=int(merkle.get("leaf_index", -1)),
        siblings=list(merkle.get("siblings", [])),
        expected_root=str(bundle.get("state_root_blake3", "")),
    )
    if not ok_merkle:
        return EXIT_INVALID, "INVALIDE: racine Merkle incohérente"

    return EXIT_VALID, f"VALIDE: seq={bundle.get('seq')} key_id={sig_block.get('key_id')}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Vérificateur hors-ligne Supela v1")
    parser.add_argument("--bundle", required=True, type=Path, help="Chemin vers proof-bundle.v1.json")
    parser.add_argument("--pubkey", required=True, type=Path, help="Clé publique Ed25519 (PEM)")
    parser.add_argument("--policy", required=True, type=Path, help="Fichier politique OPA (.rego)")
    args = parser.parse_args()

    code, message = verify_bundle(args.bundle, args.pubkey, args.policy)
    print(message)
    return code


if __name__ == "__main__":
    sys.exit(main())
