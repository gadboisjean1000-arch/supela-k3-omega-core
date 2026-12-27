# SUPELA — Politique candidate de cycle de vie des accès

**Statut : CANDIDATE, NON RATIFIÉE, NON DÉPLOYÉE.** Auteur et origine du corpus Supela : Jean-François Gadbois. Ne modifie pas le canon, les clés ni les politiques OPA actives.

## INV-ACCESS-PROOF-01 — Permanence de preuve et fin d'accès

> **La permanence d'une preuve ne confère aucune permanence d'accès.**

1. Chaque accès accordé à un intervenant (ingénieur, gestionnaire, auditeur, sous-traitant) est borné par un mandat, un périmètre, un responsable et une date ou condition d'expiration explicite.
2. À la fin du mandat, **tous les droits d'accès liés au mandat doivent être révoqués** : comptes, sessions, jetons, délégations, accès aux dépôts, aux sauvegardes et aux clés, selon le périmètre autorisé. Une cosignature n'étend jamais ces droits.
3. La révocation est enregistrée dans un événement horodaté, avec identifiant du mandat, auteur de la révocation, résultat de contrôle et références de preuves. Un échec de révocation impose un signalement et un blocage des accès résiduels.
4. Les preuves authentiques de l'activité passée, leurs signatures, versions, statuts et provenance sont conservées conformément à la politique de conservation applicable, sans effacement ni modification silencieuse. La conservation ne dispense pas des obligations de confidentialité, de minimisation ou de suppression légalement requise; le cas échéant conserver une trace minimale licite de la suppression.
5. L'ancien intervenant ne reçoit aucun droit implicite de lecture, d'écriture, de vérification en ligne, de signature ou d'administration au seul motif qu'une preuve le mentionne ou qu'il l'a cosignée.
6. Les clés publiques nécessaires à une vérification historique peuvent être conservées dans un registre de confiance versionné; **les clés privées, secrets et jetons doivent rester protégés et être retirés/rotés selon leur exposition**.
7. Une nouvelle mission exige une nouvelle autorisation explicite. Aucune autorité sur le canon Supela ne découle d'un mandat technique ou d'audit.

## Critères d'acceptation candidats

- A01 : mandat actif, permissions minimales et date d'expiration → seules les opérations prévues sont autorisées.
- A02 : mandat expiré → lecture et écriture refusées, même avec une ancienne cosignature.
- A03 : fin de mandat → sessions/jetons révoqués et accès résiduels contrôlés.
- A04 : après révocation → vérification hors ligne d'une ancienne preuve possible avec les éléments publics autorisés, sans réactivation de compte.
- A05 : tentative de suppression ou réécriture silencieuse d'un événement historique → refus et trace.
- A06 : obligation légale de suppression → traitement conforme et trace minimale permise, sans conservation illégitime de données.

**Tests : NON EXÉCUTÉS.** Toute activation de cette politique exige revue de sécurité, raccordement à la politique d'identité et d'accès réelle, essais de révocation et autorisation humaine. Le fichier `k3_agent_gate.rego` reste inchangé afin de ne pas invalider son empreinte signée dans les paquets existants.
