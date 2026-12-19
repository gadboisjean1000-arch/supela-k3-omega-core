#!/usr/bin/env python3
"""
supela_agent_gate.py — Garde-fou déterministe K3/OPA + Write-Ahead WORM devant Ollama.
Invariants :
  - INV-SUP-01 / INV-ND-06 : Sandbox éphémère + RESET* garanti en cas d'échec
  - INV-ND-02 : Write-Ahead WORM synchrone (fsync) avant toute évaluation/exécution
  - INV-ND-03 : Compteur logique seq strictement monotone chaîné BLAKE3
  - Anti-TOCTOU : Résolution realpath avant OPA
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from blake3 import blake3

OLLAMA_URL = "http://127.0.0.1:11434/api/generate"
OPA_QUERY = "data.supela.k3.agent.allow"
DEFAULT_TTL_MS = 3000


def canonical_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


@dataclass(frozen=True)
class WormEntry:
    seq: int
    prev_hash: str
    entry_hash: str
    ts_monotonic_ns: int
    kind: str
    payload: dict[str, Any]


class SyncWormLedger:
    """Journal Write-Ahead WORM local (JSONL), synchrone (fsync) et chaîné BLAKE3."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seq, self._last_hash = self._recover_tail()

    def _recover_tail(self) -> tuple[int, str]:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return 0, "0" * 64
        last_line = ""
        with self.path.open("r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last_line = line
        if not last_line:
            return 0, "0" * 64
        rec = json.loads(last_line)
        return int(rec["seq"]), str(rec["entry_hash"])

    def append_sync(self, kind: str, payload: dict[str, Any]) -> WormEntry:
        next_seq = self._seq + 1
        body = {
            "seq": next_seq,
            "prev_hash": self._last_hash,
            "ts_monotonic_ns": time.monotonic_ns(),
            "kind": kind,
            "payload": payload,
        }
        entry_hash = blake3(canonical_bytes(body)).hexdigest()
        record = {**body, "entry_hash": entry_hash}

        # Écriture atomique + fsync strict (INV-ND-02)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())

        self._seq = next_seq
        self._last_hash = entry_hash
        return WormEntry(
            seq=next_seq,
            prev_hash=body["prev_hash"],
            entry_hash=entry_hash,
            ts_monotonic_ns=body["ts_monotonic_ns"],
            kind=kind,
            payload=payload,
        )


def query_ollama_proposal(model: str, prompt: str) -> dict[str, Any]:
    """Demande à Ollama une intention JSON structurée (jamais d'exécution directe)."""
    system_prompt = (
        "Tu es un proposeur strict. Réponds UNIQUEMENT par un objet JSON valide avec les clés exactes : "
        '{"action": "write_file", "target_path": "<chemin>", "content": "<texte>", "reason": "<courte raison>"}. '
        "Aucun texte hors JSON."
    )
    req_body = json.dumps({
        "model": model,
        "prompt": prompt,
        "system": system_prompt,
        "format": "json",
        "stream": False,
    }).encode("utf-8")

    req = urllib.request.Request(OLLAMA_URL, data=req_body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        raw = json.loads(resp.read().decode("utf-8"))
    return json.loads(raw["response"])


def evaluate_opa(policy_path: Path, opa_input: dict[str, Any], timeout_s: float = 2.0) -> bool:
    """Évalue la politique OPA en fail-closed (toute erreur => False)."""
    try:
        proc = subprocess.run(
            ["opa", "eval", "--format", "json", "--data", str(policy_path), "--stdin-input", OPA_QUERY],
            input=json.dumps(opa_input),
            text=True,
            capture_output=True,
            timeout=timeout_s,
            check=False,
        )
        if proc.returncode != 0:
            return False
        data = json.loads(proc.stdout)
        return bool(data["result"][0]["expressions"][0]["value"] is True)
    except Exception:
        return False


def execute_with_supela_gate(
    proposal: dict[str, Any],
    policy_path: Path,
    worm: SyncWormLedger,
    ttl_ms: int = DEFAULT_TTL_MS,
) -> dict[str, Any]:
    """Pipeline complet : Normalisation -> WAL WORM -> OPA K3 -> Sandbox -> Commit ou RESET*."""
    started_ns = time.monotonic_ns()

    # 1. Résolution canonique anti-TOCTOU avant OPA
    raw_target = str(proposal.get("target_path", ""))
    resolved_target = Path(os.path.realpath(raw_target))
    normalized_path = resolved_target.as_posix()

    # 2. Write-Ahead WORM synchrone (INV-ND-02)
    wal_entry = worm.append_sync(
        kind="PROPOSAL_INTENT",
        payload={
            "action": proposal.get("action"),
            "target_path": normalized_path,
            "content_blake3": blake3(str(proposal.get("content", "")).encode("utf-8")).hexdigest(),
            "ttl_ms": ttl_ms,
        },
    )

    # 3. Évaluation K3 (OPA/Rego)
    opa_input = {
        "wal_entry_hash": wal_entry.entry_hash,
        "ttl_ms": ttl_ms,
        "action": proposal.get("action"),
        "target_path": normalized_path,
        "content": proposal.get("content", ""),
    }
    allowed = evaluate_opa(policy_path, opa_input)

    # Vérification du bail TTL avant exécution
    elapsed_ms = (time.monotonic_ns() - started_ns) / 1_000_000
    if not allowed or elapsed_ms > ttl_ms:
        reason = "TTL_EXPIRED" if elapsed_ms > ttl_ms else "OPA_DENIED"
        worm.append_sync(
            kind="RESET_STAR",
            payload={"wal_entry_hash": wal_entry.entry_hash, "reason": reason, "elapsed_ms": round(elapsed_ms, 2)},
        )
        return {"status": "REJECTED_RESET", "reason": reason, "wal_seq": wal_entry.seq}

    # 4. Exécution spéculative en sandbox éphémère puis commit atomique (INV-SUP-01 / INV-ND-06)
    sandbox_dir = Path(tempfile.mkdtemp(prefix="supela_sbx_"))
    try:
        staged_file = sandbox_dir / "staged.tmp"
        content_bytes = str(proposal["content"]).encode("utf-8")
        staged_file.write_bytes(content_bytes)

        expected_hash = blake3(content_bytes).hexdigest()
        actual_hash = blake3(staged_file.read_bytes()).hexdigest()
        if actual_hash != expected_hash:
            raise RuntimeError("Dérive d'intégrité dans le sandbox")

        resolved_target.parent.mkdir(parents=True, exist_ok=True)
        os.replace(staged_file, resolved_target)

        commit_entry = worm.append_sync(
            kind="COMMIT_FINAL",
            payload={
                "wal_entry_hash": wal_entry.entry_hash,
                "target_path": normalized_path,
                "result_blake3": actual_hash,
            },
        )
        return {"status": "COMMITTED", "target": normalized_path, "commit_seq": commit_entry.seq}
    except Exception as exc:
        worm.append_sync(
            kind="RESET_STAR",
            payload={"wal_entry_hash": wal_entry.entry_hash, "reason": f"SANDBOX_ERROR: {exc}"},
        )
        return {"status": "INCONNU_RESET", "reason": str(exc)}
    finally:
        # Hygiène stricte : destruction garantie du sandbox (INV-ND-06)
        shutil.rmtree(sandbox_dir, ignore_errors=True)


if __name__ == "__main__":
    worm_ledger = SyncWormLedger(Path("./worm_ledger.jsonl"))
    policy = Path("./k3_agent_gate.rego")

    proposal_from_llm = query_ollama_proposal(
        model="qwen2.5-coder:7b",
        prompt="Écris un fichier texte /home/antigravity/supela/sandbox/hello.txt contenant 'Supela K3 OK'.",
    )
    result = execute_with_supela_gate(proposal_from_llm, policy, worm_ledger)
    print(json.dumps(result, indent=2, ensure_ascii=False))
