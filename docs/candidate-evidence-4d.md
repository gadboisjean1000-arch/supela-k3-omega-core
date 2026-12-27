# Supela K3-Ω — Contrat candidat de preuve portable 4D

Statut : **CANDIDAT NON RATIFIÉ**. Auteur du corpus source : Jean-François Gadbois. Cette proposition ne modifie aucun invariant ni le canon. Aucun test n'est déclaré exécuté ici.

## But

Conserver l'identité, la provenance, les transformations et les statuts de preuves sans imposer de dépendance à Supela pour la vérification. L'intégrité cryptographique n'établit pas la vérité de la proposition, et une vérification technique n'accorde aucune autorité normative.

## Contrat logique minimal

- `schema`: identifiant versionné de ce contrat (`supela-evidence-4d/v0.1-candidate`).
- `object_id`, `event_id`, `tenant_id`: identifiants stables, sans confusion entre client et auteur.
- `occurred_at`, `received_at`: dates UTC distinctes; inconnues explicites, jamais inventées.
- `state_before`, `delta`, `state_after`: transition non destructive, avec motif et événement antérieur.
- `provenance`: source, producteur, activité, dépendances, version et environnement; inconnu si non établi.
- `evidence`: identifiant et référence de l'artefact, algorithme et empreinte calculée sur octets exacts, signature, identifiant de clé et chaîne de confiance, si disponibles.
- `qualification`: statut épistémique, portée, justification, limites, preuves manquantes.
- `authority`: décision humaine, mandat et ratification distincts; absence = `null`.
- `previous_event_id`: chaînage temporel; ne jamais remplacer silencieusement un événement antérieur.

## Format d'export candidat

Paquet versionné contenant `manifest.json`, artefacts autorisés, `events.jsonl`, clés publiques ou références de confiance, schémas et instructions de vérification. Un export ne contient ni secrets ni données non autorisées. Le client peut conserver le paquet et le vérifier hors ligne. Canoniser les métadonnées JSON selon RFC 8785 avant de les signer; préciser séparément les octets originaux des artefacts. Les signatures doivent couvrir les identifiants, la portée, la version de schéma, la provenance et les empreintes. Une empreinte seule n'authentifie pas l'émetteur.

## Règles de décision

1. Empreinte incohérente : **INVALIDE**, trace de l'échec conservée.
2. Signature manquante ou chaîne de confiance non établie : **INCONNU** pour l'authenticité; ne jamais promouvoir en conforme.
3. Provenance incomplète : conserver la donnée et marquer les champs inconnus; ne pas inventer de source.
4. Correction : créer un nouvel événement lié au précédent, sans supprimer l'original.
5. Contradiction ou preuve réfutée : réévaluer les dépendances concernées, sans présumer du statut final.
6. Ratification : réservée à une autorité humaine habilitée et authentifiée.

## Épreuves à implémenter et exécuter

- T01 : changement d'un octet d'artefact → rejet d'intégrité.
- T02 : signature valide mais clé non autorisée → authenticité non établie.
- T03 : provenance absente → INCONNU, pas de fabrication de provenance.
- T04 : correction → ancien et nouvel états reconstructibles avec motif.
- T05 : rupture de lien de dépendance → statut affecté recalculé et journalisé.
- T06 : export, arrêt de Supela, vérification hors ligne avec outil indépendant → même verdict cryptographique sur le périmètre déclaré.
- T07 : tentative d'action hors permission → refus et journalisation.
- T08 : preuve techniquement intacte mais assertion factuellement fausse → ne pas déclarer la vérité établie.

**Statut des épreuves : NON EXÉCUTÉES.** Critères proposés, non résultats. Prochaines étapes : relier le contrat aux modules existants sans duplication, ajouter un vérificateur indépendant, exécuter les tests sur deux environnements et conserver les journaux bruts. Toute promotion au canon nécessite une décision humaine explicite.
