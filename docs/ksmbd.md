# Onglet ksmbd (branche `feat/ksmbd`)

Gestion du serveur SMB3 du noyau (ksmbd + ksmbd-tools) : configuration par
paramètres, simulateur d'empilement des permissions, conversion Samba → ksmbd.

Code : `file-sharing/src/tabs/ksmbd/`

| Fichier | Rôle |
|---|---|
| `ksmbd-params.ts` | catalogue des paramètres (portée, type, défaut, catégorie) + lecture des valeurs comme ksmbd-tools |
| `ini.ts` | lecture / écriture smb.conf / ksmbd.conf |
| `permission-stack.ts` | modèle de l'empilement : connexion, identité, création, couches d'accès |
| `samba-to-ksmbd.ts` | conversion avec rapport ligne par ligne |
| `ksmbd-manager.ts` | accès serveur (ksmbd.conf, Samba, comptes, sondes RDMA / noyau / ZFS) |
| `rdma-sge.ts` | limite SGE de SMB Direct (ksmbd exige `max_send_sge >= 6`, qedr n'en a que 4) |
| `ui/*.vue` | onglet, éditeur de paramètres, simulateur, conversion |
| `ksmbd.test.ts` | tests vitest des modules purs |

## Comment ksmbd empile les permissions

Vérifié dans le code de ksmbd-tools (`tree_conn.c`, `share.c`, `config_parser.c`)
et du noyau (`smb2pdu.c`, `smb_common.c`, `vfs.c`, `fs/namei.c`).

### 1. Connexion au partage (ksmbd.mountd)

1. Mauvais mot de passe + `map to guest = never` → refus.
2. Mode de départ : `read only` s'il est défini, sinon le premier défini parmi `writable`, `writeable`, `write ok` (dans cet ordre). Chaque clé est héritée **séparément** de [global] : `writable = no` en [global] l'emporte sur `writeable = yes` dans le partage. Sans aucune de ces clés : lecture seule.
3. Invité : `restrict anonymous` = 1 ou 2 (toute autre valeur vaut 0) sans `guest ok` → refus ; `guest ok = yes` → accepté comme invité **sans consulter les listes**.
4. Le compte doit exister dans `ksmbdpwd.db` (`ksmbd.adduser`).
5. `invalid users` → refus.
6. `read list` → lecture seule, et **`valid users` n'est pas consulté**.
7. `write list` → écriture, et **`valid users` n'est pas consulté**.
8. `valid users` → refus si non membre.

**`hosts allow`, `hosts deny` et `admin users` n'ont aucun effet** : ksmbd-tools les range dans
`KSMBD_SHARE_CONF_IS_BROKEN` (`include/management/share.h`) et ne les lit jamais, ni dans un partage
ni dans [global]. Toute restriction par adresse doit passer par le pare-feu ou par
`interfaces` + `bind interfaces only`.

`@groupe` est développé au chargement de la config (groupe primaire + membres secondaires), en ne gardant que les comptes présents dans la base ksmbd : un `valid users = @groupe` sans membre ksmbd refuse tout le monde. `+groupe` / `&groupe` (Samba) ne sont pas reconnus.

### 2. Identité des opérations (noyau)

`fsuid` = utilisateur ou `force user` ; `fsgid` = groupe primaire, `force group`, ou groupe primaire du `force user`. **Les groupes secondaires de l'utilisateur connecté restent actifs** même avec `force user`. Le compte `force user` doit seulement exister comme compte Unix.

### 3. Création d'un fichier ou dossier (noyau)

1. Mode demandé : mode POSIX du client Linux (extensions SMB 3.1.1) ou tous les bits.
2. `& create mask` (`directory mask`) puis `| force create mode` (`force directory mode`).
3. Dossier : `vfs_mkdir` masque avec `S_IRWXUGO|S_ISVTX` → un setgid venu de `directory mask` / `force directory mode` est perdu.
4. Si le parent **n'a pas d'ACL POSIX par défaut** (toujours vrai en `acltype=off`), l'**umask des workers ksmbd** est appliqué : 0022 sur les noyaux récents (kworker sur `init_fs`), à vérifier avec `grep Umask /proc/$(pgrep -x kthreadd)/status` (l'onglet le lit). L'écriture groupe disparaît alors, même avec `force create mode = 0060`. Avec une ACL par défaut, c'est elle qui décide.
5. Dossier parent setgid → groupe du parent, et setgid propagé aux sous-dossiers.
6. `inherit owner = yes` → UID du parent seulement (via `i_uid_write`, persistance non garantie).
7. ACL : descripteur envoyé par le client, sinon héritage NT (`acl_xattr`), sinon, sur un FS avec ACL POSIX et sans ACL par défaut, `ksmbd_vfs_set_init_posix_acl` pose `user::`, `user:<uid>`, `group::`, `group:<gid>`, `mask::rwx`, `other::` (+ la même en ACL par défaut pour un dossier). Le masque rwx est recopié dans les bits groupe du mode : `stat` affiche g=rwx avec « + » alors que le groupe propriétaire garde ses droits réels.

### 4. Chaque accès

Connexion en lecture seule → toute écriture refusée ; puis DACL NT (`security.NTACL`, avec `acl_xattr`) **et** droits POSIX : les deux doivent accorder l'accès.

## Pièges du parseur ksmbd-tools

- Clés insensibles à la casse mais **espaces significatifs** (`readonly` ≠ `read only`), pas d'alias Samba (`create mode`, `public`, `browsable`… ignorés).
- **La première occurrence d'une clé gagne** (Samba : la dernière) ; une valeur vide n'enregistre pas la clé.
- **Une valeur s'arrête au premier `;` ou `#`** : `veto files = /.DS_Store/#recycle/` est lu `/.DS_Store/`.
- Pas de continuation de ligne `\` ; une ligne sans `=`, ou un paramètre avant toute section, fait rejeter le fichier.
- **Fin de ligne Windows** : un `\r` est un caractère non imprimable, un ksmbd.conf CRLF est rejeté en entier.
- Une section n'est reconnue que si rien d'autre qu'un commentaire ne suit `]`, et son nom (non rogné : `[ data ]` est le partage « ␣data␣ ») ne contient ni `[` ni `]`. Une clé ne peut contenir ni `;` ni `#`.
- **Les espaces avant un commentaire ou en fin de ligne sont gardés** : `path = /tank/a   ; principal` partage « /tank/a␣␣␣ », qui n'existe pas. L'onglet le signale pour `path`, `root directory`, `force user`, `force group` et `guest account`, et réenregistre la valeur sans ces espaces.
- Booléens par préfixe de `yes`, `true`, `1`, `enable` ; `on` vaut **faux**.
- `server signing` / `smb3 encryption` : `enabled`, `auto`, `mandatory`, sinon **disabled** (`required`, `yes`… → disabled sans message). Dans un partage, `smb3 encryption = disabled` signifie seulement « non exigé ».
- `map to guest = bad password` est désactivé dans le code.
- `max connections` en [global] plafonne **tout le serveur** (défaut 256) et n'est pas propagé ; dans un partage, défaut 128.
- `interfaces` attend des **noms** de netdev, pas des adresses.
- **SMB Direct exige `max_send_sge >= 6`** (`SMB_DIRECT_MAX_SEND_SGES`, contrôle de d1626940 ; le client cifs exige la même valeur) : ksmbd refuse sinon le périphérique (`smb_direct: device <dev> max_send_sge/max_recv_sge = 4/4 too small`). C'est le cas de `qedr` (QLogic FastLinQ QL41xxx) : SMB Direct y est impossible, NFS/RDMA reste possible. La sonde lit `max_sge` (`ibv_devinfo -v`, paquet ibverbs-utils) et ce message dans dmesg, et l'onglet l'affiche.
- **Enregistrement vérifié** : un fichier que ksmbd-tools rejetterait (ligne sans `=`, clé avant toute section, caractère de contrôle) n'est jamais écrit ; depuis l'éditeur par paramètres, une valeur contenant `;` ou `#` (que ksmbd-tools couperait : `path = /tank/a#b` partagerait `/tank/a`), un partage sans `path` et un espace final dans un chemin ou un compte sont refusés. Un ksmbd.conf présent mais illisible donne une erreur au lieu d'une configuration vide.
- **`ksmbd.control --reload` ne relit que les partages** : un changement de [global] (RDMA, multicanal, interfaces, signature, protocole, durable handles…) exige `systemctl restart ksmbd` (= `ksmbd.control --shutdown` puis `ksmbd.mountd`). L'onglet le détecte et propose le redémarrage.

## Conversion Samba → ksmbd

Lit `smb.conf` et le registre (`net conf list`, utilisé par cockpit-file-sharing), puis :

- normalise clés et valeurs (signature / chiffrement : `yes`, `auto`, `desired`… → `auto` ; `required`, `force`… → `mandatory`) ;
- signale chaque paramètre abandonné (security ADS, passdb, shadow_copy2, recycle, full_audit, catia, inherit permissions, %U, valeurs contenant `;` ou `#`…) ; une valeur contenant `;` ou `#` sur `path`, `valid users`, `invalid users`, `read list`, `hosts allow` ou `hosts deny` est **bloquante** (le partage serait plus ouvert, ou sans dossier) ;
- **abandonne `hosts allow`, `hosts deny` et `admin users` avec un avertissement bloquant** (la restriction d'accès disparaît) ;
- avertit quand `read list` / `write list` contiennent des entrées absentes de `valid users` (elles y échapperaient) et, par défaut, les retire ; signale les entrées présentes dans les deux listes ;
- retire les entrées entre guillemets contenant un espace (`"@Domain Users"`), non exprimables ;
- recopie `max connections` de [global] dans chaque partage ;
- ne garde que les noms d'interface dans `interfaces` (sinon pas de `bind interfaces only`) ;
- signale l'absence de `follow symlinks` (Samba suit les liens par défaut, ksmbd non) ;
- n'active Kerberos que pour `kerberos method` avec keytab ;
- ignore [homes] / [printers] ; convertit `fruit:time machine` ;
- ignore [IPC$] (géré par ksmbd) ; **écarte avec un avertissement bloquant les partages dont le nom est invalide pour ksmbd** (plus de 63 octets, `[ ] ; # = / \ : * ? " < > |`) ;
- ajoute RDMA (`server multi channel support`, `smbd max io size`, `interfaces`, `bind interfaces only`), `durable handles`, `smb2 leases`, tailles d'E/S, signature, chiffrement, dialecte minimal ;
- produit la liste des commandes à exécuter (comptes `ksmbd.adduser`, découpés comme ksmbd-tools et échappés pour le shell, `force user` comme simple compte Unix, arrêt de Samba, vérifs RDMA, port 5445 pour iWARP, `systemctl restart ksmbd`).

Le résultat est chargé dans l'éditeur ; l'écriture crée `ksmbd.conf.bak-<date>`, lance
`ksmbd.control --reload` pour les partages et signale si un redémarrage complet est nécessaire.

## Tests

```bash
cd file-sharing && yarn vitest run src/tabs/ksmbd
```

## NFSv4.1 sur les mêmes chemins

Voir [nfsv4.md](nfsv4.md) : ksmbd ne coordonne ni ses oplocks / baux ni ses modes de partage avec NFS ;
sur un partage double protocole, `oplocks = no` et pas d'`acl_xattr`.

## Dialectes SMB et performances

L'onglet ksmbd propose une case par dialecte (`SMB2_10`, `SMB3_00`, `SMB3_02`, `SMB3_11`), ramenée à la plage contiguë
`server min protocol` … `server max protocol` (`smb-dialects.ts`), et un groupe « Performances » (multicanal,
`smbd max io size`, `smb2 max read/write/trans/credits`, signature, chiffrement, baux, poignées durables).
Détails dans `docs/nfsv4.md`, section « Dialectes SMB ».
