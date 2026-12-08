# Passation — audit de sécurité du 2026-12-08

Branche : `security/audit-2026-12-08`. Créée par une session Claude à la demande de Momo.
Rapport complet et vue d'ensemble : projet Claude « GITHUB HEIPHAISTOS », docs `claude/audit-securite-github-2026-12-08.md` et `claude/passation-corrections-securite.md`.

**Rien n'a été compilé ni testé.** Les commits ne touchent que des lockfiles, des fichiers de config et de la doc. Avant de fusionner : build + tests.

## Fait sur cette branche

- base: main @ bd87ccf
- npm audit fix [app/package-lock.json] rc=0: found 0 vulnerabilities
- npm audit fix [website/package-lock.json] rc=0: found 0 vulnerabilities
- commit: fix(deps): npm audit fix (lockfile uniquement)
- cargo update [app/src-tauri/Cargo.lock] tentés=20 échecs=2 ['zvariant@5.11.0', 'zvariant_derive@5.11.0']
- commit: fix(deps): cargo update ciblé sur les crates vulnérables
- commit: ci: épingle les actions tierces par SHA de commit
- commit: chore: active Dependabot (mises à jour hebdomadaires groupées)

## Vulnérabilités de dépendances (OSV)

- Avant : 2 critiques, 4 hautes, 5 moyennes, 23 basses
- Après : 2 critiques, 4 hautes, 2 moyennes, 12 basses
- Critiques/hautes restantes : quick-xml@0.39.4, zip@4.6.1

## Reste à faire ici

- Restent `zip 4.6.1` (via `tauri-plugin-updater 2.10.1`) et `quick-xml 0.39.4` (via `plist 1.9.0`) : attendre / monter les versions amont.
- `app/src-tauri/tauri.conf.json` a `"csp": null` : définir une CSP (non fait, peut casser l'UI, à tester).
- `.github/workflows/pr-labeler.yml` utilise `pull_request_target` : vérifier qu'il ne fait jamais de checkout du code de la PR.
- `compare.yml` et `winget.yml` n'ont pas de bloc `permissions:` : ajouter le minimum nécessaire.
- Compiler et lancer les tests, puis ouvrir la PR vers la branche par défaut.
- Supprimer ce fichier avant la fusion.

## Ajout du second passage (18 h 30)
- `app/src-tauri/capabilities/default.json` accorde `shell:allow-execute` et `shell:allow-spawn` ; avec `"csp": null`, une XSS dans la webview donnerait une exécution de commandes. Définir une CSP et réduire les portées shell au strict nécessaire (non fait : à tester).
- `.github/workflows/publish.yml:122,137,145` : `${{ github.ref_name }}` interpolé dans des commandes shell ; le passer par `env:` (voir la correction faite sur ForgeOpti).
