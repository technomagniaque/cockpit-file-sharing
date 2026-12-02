# Tests — cockpit-file-sharing (branche feat/ksmbd)

Hôte : poste de développement (jamais sur le NAS : aucun outil de compilation sur une machine critique).

Depuis un clone neuf, les tests se lancent ainsi :

```bash
git clone --recurse-submodules -b feat/ksmbd https://github.com/technomagniaque/cockpit-file-sharing.git
cd cockpit-file-sharing
npm i -g @yarnpkg/cli-dist@4.6.0          # si corepack ne peut pas joindre repo.yarnpkg.com
export COREPACK_ENABLE_STRICT=0 YARN_NODE_LINKER=node-modules
yarn install
yarn workspace @45drives/houston-common-lib run build
yarn workspace @45drives/houston-common-ui run build
cd file-sharing && yarn vitest run         # attendu : 15 fichiers, 208 tests OK (exit 1 à cause de 2 « Unhandled Rejection » amont, voir notes)
yarn build-only                            # compilation de production
```

Notes :

- `houston-common` pointe vers le dépôt amont `45Drives/houston-common` (le chemin relatif
  `../houston-common.git` ne fonctionnait pas pour la copie `technomagniaque`).
- `YARN_NODE_LINKER=node-modules` : `.yarnrc.yml` est ignoré par Git, et le mode PnP par défaut
  refuse la dépendance indirecte `vue` de `@vue/devtools-core`.
- Vitest affiche 3 ou 4 « Unhandled Rejection » venant de `houston-common-lib/lib/driver/nodeDriver.ts`
  (dépôt amont) : sans effet sur les résultats.
- `src/common/smb-safety.test.ts` exécute les vrais scripts shell de bascule et de restauration
  dans bash, avec de faux `systemctl`, `ss`, `net` et `testparm`.
- `src/tabs/ksmbd/amelio-2026-11-30.test.ts` couvre les corrections du 2026-11-30 : validation
  avant écriture de ksmbd.conf, erreurs de lecture signalées, continuation « \\ » de smb.conf,
  conversion Samba → ksmbd (comptes, noms de partage), modules Samba chargés par chemin.
- `src/tabs/ksmbd/amelio-2026-12-01.test.ts` couvre la reprise du 2026-12-01 : lecture exacte de
  ksmbd-tools (CRLF, sections, clés, espaces finaux), contrôles avant écriture, clés d'accès bloquantes
  à la conversion, restauration de sauvegarde (chemins locaux, validation, retour arrière) et sonde
  du commutateur (comptes illisibles), dont le vrai script bash avec un faux `pdbedit`.
