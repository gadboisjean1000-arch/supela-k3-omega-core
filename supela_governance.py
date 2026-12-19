#!/usr/bin/env python3
"""
supela_governance.py — Gouvernance exécutable Supela-K3-Ω :
  - Étalon fond_0 (sha256(b"") == e3b0c442...b855)
  - LC-11 : Annotations non effaçables dans le journal WORM (trace d'origine préservée)
  - LC-12 : Renouvellement de cycle ancré sur fond_0
  - IVI-Ω : Gabarit de calcul du premier méso-cycle (2027-01-20)
"""

from __future__ import annotations

import hashlib
import json
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from supela_agent_gate import SyncWormLedger, WormEntry

FOND_0_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def verify_fond_0() -> str:
    """Vérifie l'étalon universel du vide. Lève RuntimeError en fail-closed si dérive."""
    actual = hashlib.sha256(b"").hexdigest()
    if actual != FOND_0_SHA256:
        raise RuntimeError(f"Échec étalon fond_0: attendu={FOND_0_SHA256}, réel={actual}")
    return actual


def annotate_lc11(
    worm: SyncWormLedger,
    *,
    target_seq: int,
    target_entry_hash: str,
    act_id: str,
    author: str,
    location: str,
    opposable_criterion: str,
    amendment_note: str,
) -> WormEntry:
    """LC-11 : Ajoute une annotation formelle datée sans jamais effacer l'entrée d'origine."""
    fond_0 = verify_fond_0()
    if not opposable_criterion.strip():
        raise ValueError("LC-11: critère opposable requis (anti-dissolution)")
    return worm.append_sync(
        kind="LC11_ANNOTATION",
        payload={
            "target_seq": target_seq,
            "target_entry_hash": target_entry_hash,
            "act_id": act_id,
            "author": author,
            "location": location,
            "opposable_criterion": opposable_criterion,
            "amendment_note": amendment_note,
            "fond_0_anchor": fond_0,
            "non_erasable": True,
        },
    )


def renew_cycle_lc12(
    worm: SyncWormLedger,
    *,
    cycle_id: str,
    scheduled_date: str,
    previous_root_hash: str,
) -> WormEntry:
    """LC-12 : La complétude est le départ d'un nouveau cycle qui se renouvelle au vide (fond_0)."""
    fond_0 = verify_fond_0()
    return worm.append_sync(
        kind="LC12_CYCLE_RENEWAL",
        payload={
            "cycle_id": cycle_id,
            "scheduled_date": scheduled_date,
            "previous_root_hash": previous_root_hash,
            "fond_0_anchor": fond_0,
        },
    )


@dataclass(frozen=True)
class IviOmegaInput:
    """Paramètres d'évaluation du méso-cycle IVI-Ω (couplage INV-Ω-01 / INV-Ω-02)."""

    cycle_id: str
    invariants_verified_locally: int
    invariants_total: int
    external_reviews_count: int
    external_reviews_target: int
    bevs_documented: int
    omis_declared: int
    omis_undeclared_discovered: int


@dataclass(frozen=True)
class IviOmegaResult:
    cycle_id: str
    fond_0_verified: bool
    coherence_score_omega_01: float
    vitality_score_omega_02: float
    epistemic_closure_penalty: float
    ivi_omega: float
    status: str


def compute_ivi_omega(inp: IviOmegaInput) -> IviOmegaResult:
    """Calcule l'indice de vitalité institutionnelle IVI-Ω en fail-closed."""
    verify_fond_0()
    if inp.invariants_total <= 0 or inp.external_reviews_target <= 0:
        raise ValueError("Paramètres totaux doivent être > 0")

    omega_01 = min(1.0, inp.invariants_verified_locally / inp.invariants_total)
    ext_ratio = min(1.0, inp.external_reviews_count / inp.external_reviews_target)
    bev_factor = 1.0 if inp.bevs_documented >= 1 else 0.0
    omega_02 = round(0.7 * ext_ratio + 0.3 * bev_factor, 4)

    # Niveau 6 : omission déclarée = 0 pénalité ; omission non déclarée = pénalité stricte
    penalty = min(1.0, 0.25 * inp.omis_undeclared_discovered)
    ivi = round(max(0.0, (0.5 * omega_01 + 0.5 * omega_02) - penalty), 4)

    if inp.omis_undeclared_discovered > 0:
        status = "FRICTION_UNDECLARED_OMISSION"
    elif inp.external_reviews_count == 0:
        status = "L3_LOCAL_VERIFIED_AWAITING_L4_EXTERNAL"
    elif ivi >= 0.8:
        status = "L4_QUALIFIED_READY"
    else:
        status = "MESO_CYCLE_IN_PROGRESS"

    return IviOmegaResult(
        cycle_id=inp.cycle_id,
        fond_0_verified=True,
        coherence_score_omega_01=round(omega_01, 4),
        vitality_score_omega_02=omega_02,
        epistemic_closure_penalty=penalty,
        ivi_omega=ivi,
        status=status,
    )


def run_self_tests() -> None:
    assert verify_fond_0() == FOND_0_SHA256
    with tempfile.TemporaryDirectory(prefix="supela_gov_") as tmpdir:
        ledger_path = Path(tmpdir) / "gov_worm.jsonl"
        worm = SyncWormLedger(ledger_path)

        e1 = worm.append_sync("SEAL_OMEGA_DELTA_INF", {"text": "Ce qui a été inscrit ne peut être effacé."})
        e2 = annotate_lc11(
            worm,
            target_seq=e1.seq,
            target_entry_hash=e1.entry_hash,
            act_id="BEV-2026-002",
            author="Jean-François Gadbois (Jef)",
            location="Montréal (QC)",
            opposable_criterion="Exigence mathématique opposable / étalon fond_0",
            amendment_note="Nuance du fluide (plan Mer) confirmée le 2026-12-18 21:07 HNE.",
        )
        e3 = renew_cycle_lc12(
            worm,
            cycle_id="MESO-2027-01-20",
            scheduled_date="2027-01-20",
            previous_root_hash=e2.entry_hash,
        )
        assert e1.seq == 1 and e2.seq == 2 and e3.seq == 3
        lines = ledger_path.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 3  # Trace d'origine préservée (non effacée)

        ivi = compute_ivi_omega(
            IviOmegaInput(
                cycle_id="MESO-2027-01-20",
                invariants_verified_locally=6,
                invariants_total=6,
                external_reviews_count=0,
                external_reviews_target=2,
                bevs_documented=1,
                omis_declared=4,
                omis_undeclared_discovered=0,
            )
        )
        assert ivi.status == "L3_LOCAL_VERIFIED_AWAITING_L4_EXTERNAL"
        assert ivi.ivi_omega == 0.65
        print("[PASS] supela_governance self-tests:")
        print(json.dumps(asdict(ivi), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    run_self_tests()
