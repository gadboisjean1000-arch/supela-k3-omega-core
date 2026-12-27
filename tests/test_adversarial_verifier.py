"""Tests candidats du vérificateur existant. Aucune conformité ISO implicite.

Exécuter: python -m unittest discover -s tests -v
Dépendances: celles de supela_verify.py (blake3, cryptography).
"""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from blake3 import blake3

import supela_verify as verifier


class AdversarialVerifierTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.policy = self.root / "policy.rego"
        self.policy.write_bytes(b"package test\ndefault allow := false\n")
        self.key = Ed25519PrivateKey.generate()
        self.pubkey = self.root / "pub.pem"
        self.pubkey.write_bytes(self.key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        self.bundle = self.root / "bundle.json"
        leaf = blake3(b"artifact").hexdigest()
        self.payload = {
            "schema": verifier.SUPPORTED_SCHEMA,
            "seq": 1,
            "policy": {"bundle_blake3": verifier.hash_file_blake3(self.policy)},
            "payload_blake3": leaf,
            "state_root_blake3": leaf,
            "merkle_inclusion": {"leaf_index": 0, "siblings": []},
        }

    def write_signed(self, payload=None, signing_key=None):
        payload = copy.deepcopy(payload if payload is not None else self.payload)
        key = signing_key or self.key
        sig = key.sign(verifier.canonical_json_bytes(payload)).hex()
        payload["signature"] = {"alg": "Ed25519", "sig_hex": sig, "key_id": "test-only"}
        self.bundle.write_text(json.dumps(payload), encoding="utf-8")

    def check(self):
        return verifier.verify_bundle(self.bundle, self.pubkey, self.policy)[0]

    def test_baseline_valid(self):
        self.write_signed()
        self.assertEqual(self.check(), verifier.EXIT_VALID)

    def test_t01_policy_one_byte_change_rejected(self):
        self.write_signed()
        self.policy.write_bytes(self.policy.read_bytes() + b"x")
        self.assertEqual(self.check(), verifier.EXIT_INVALID)

    def test_t02_untrusted_signing_key_rejected(self):
        self.write_signed(signing_key=Ed25519PrivateKey.generate())
        self.assertEqual(self.check(), verifier.EXIT_INVALID)

    def test_t02_missing_public_key_unknown(self):
        self.write_signed()
        self.pubkey.unlink()
        self.assertEqual(self.check(), verifier.EXIT_UNKNOWN)

    def test_t01_signed_metadata_mutation_rejected(self):
        self.write_signed()
        data = json.loads(self.bundle.read_text())
        data["seq"] = 2
        self.bundle.write_text(json.dumps(data))
        self.assertEqual(self.check(), verifier.EXIT_INVALID)

    def test_t06_offline_verification(self):
        self.write_signed()
        # Aucune requête réseau ni appel au service Supela dans cette fonction.
        with patch.object(verifier, "verify_fond_0", return_value=True):
            self.assertEqual(self.check(), verifier.EXIT_VALID)

    def test_unknown_schema_not_promoted(self):
        self.write_signed({**self.payload, "schema": "unsupported"})
        self.assertEqual(self.check(), verifier.EXIT_UNKNOWN)

    def test_merkle_incorrect_root_rejected(self):
        self.write_signed({**self.payload, "state_root_blake3": "00" * 32})
        self.assertEqual(self.check(), verifier.EXIT_INVALID)


if __name__ == "__main__":
    unittest.main()
