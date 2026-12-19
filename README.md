# Supela-K3-Ω — Noyau d'intégrité, vérificateur hors-ligne & garde-fou K3/OPA

Implémentation **Local-First & 0$ PMU** des invariants **Supela-K3-Ω** (`INV-ND-01` à `INV-ND-06`, étalon `fond_0`, `LC-11`, `LC-12`, `IVI-Ω`).

## Architecture des fichiers

| Fichier | Rôle |
|---|---|
| `supela_verify.py` | Vérificateur CLI hors-ligne Python (`0` valide, `1` invalide, `2` INCONNU) + calibration `fond_0`. |
| `src/main.rs` / `Cargo.toml` | Binaire CLI Rust autonome `supela-verify` (zéro dépendance runtime, mêmes codes de sortie). |
| `k3_agent_gate.rego` | Porte de politique OPA/Rego (`default allow := false`, anti-traversal, `ttl_ms`, `wal_entry_hash`). |
| `supela_agent_gate.py` | Wrapper Ollama + Write-Ahead WORM synchrone (`fsync`, BLAKE3) + sandbox éphémère (`RESET*`). |
| `supela_governance.py` | Étalon `fond_0`, annotations non effaçables `LC-11`, renouvellement `LC-12`, calcul `IVI-Ω`. |
| `supela_bundle_and_test.py` | Générateur Ed25519 + `proof-bundle.v1.json` + suite adversariale (`5/5`). |
| `BEV-2026-002.md` | Fiche de friction et acte de confirmation du sceau `ΩΔ∞` (2026-12-18). |
| `CITATION.cff` / `.zenodo.json` | Métadonnées de citation pour **GitHub**, **ORCID** et archivage DOI **Zenodo**. |

## Exécution rapide

```bash
pip install blake3 cryptography
chmod +x verify_all.sh
./verify_all.sh
```

## Archivage ORCID & Zenodo

1. Renseigner votre identifiant ORCID réel dans `CITATION.cff` (champ `orcid`).
2. Pousser ce dépôt sur GitHub, puis activer le dépôt dans **Zenodo** (GitHub → Zenodo webhook) pour générer le DOI à la création d'une release (`git tag v0.1.0 && git push --tags`).
