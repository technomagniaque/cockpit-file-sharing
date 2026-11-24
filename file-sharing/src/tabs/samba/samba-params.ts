/**
 * Catalogue complet des paramètres Samba (smb.conf(5)), couvrant la quasi-totalité
 * des options utiles pour un serveur de fichiers ZFS / Linux (E/S asynchrones,
 * strict sync, io_uring, performances SMB3, sécurité, ACL/Unix, VFS, macOS/fruit,
 * corbeille, audit, liens et journalisation).
 *
 * Les champs déjà gérés en premier niveau par GlobalConfigEditor / ShareEditor
 * (workgroup, server string, log level, path, comment, guest ok, read only,
 * browseable, inherit permissions) sont exclus des formulaires pour éviter toute
 * collision, mais reconnus par la normalisation.
 */

export type SambaParamType = "bool" | "string" | "list" | "octal" | "int" | "size" | "enum" | "vfs";
export type SambaScope = "global" | "share" | "both";

export type SambaCategory =
  | "sync_aio"
  | "performance"
  | "vfs"
  | "security"
  | "network"
  | "access"
  | "unix_acl"
  | "macos"
  | "links_names"
  | "logging";

export const sambaCategoryLabels: Record<SambaCategory, string> = {
  sync_aio: "E/S asynchrones, Sync & ZFS (strict sync, AIO, sendfile)",
  performance: "Performances SMB2/3, Multicanal & Verrous",
  vfs: "Modules VFS (io_uring, Shadow Copy ZFS, Recycle, Audit)",
  security: "Protocole, Sécurité, Signature & Chiffrement",
  network: "Réseau, Interfaces & Identité",
  access: "Contrôle d'accès & Masquage (partage)",
  unix_acl: "Permissions Unix, ACL Windows & Attributs DOS",
  macos: "macOS (vfs_fruit & Time Machine)",
  links_names: "Liens symboliques, Casse & Noms de fichiers",
  logging: "Journaux, Impression & Divers",
};

export interface SambaParam {
  key: string;
  scope: SambaScope;
  type: SambaParamType;
  default: string;
  category: SambaCategory;
  description: string;
  values?: string[];
  warning?: string;
}

export const SAMBA_VFS_MODULES = [
  "io_uring",
  "acl_xattr",
  "streams_xattr",
  "catia",
  "fruit",
  "shadow_copy2",
  "zfsacl",
  "recycle",
  "full_audit",
  "aio_pthread",
  "worm",
  "crossrename",
] as const;

const PROTOCOLS = ["SMB2", "SMB2_02", "SMB2_10", "SMB3", "SMB3_00", "SMB3_02", "SMB3_11", "NT1"];

export const sambaParams: SambaParam[] = [
  // ---------------------------------------------------------------- E/S asynchrones, Sync & ZFS
  {
    key: "strict sync",
    scope: "both",
    type: "bool",
    default: "yes",
    category: "sync_aio",
    description:
      "Si « no », Samba ignore les demandes SMB2_FLUSH / fsync des clients : les écritures restent asynchrones dans ZFS (groupées en TXG toutes les ~5 s) au lieu de passer par le ZIL.",
    warning:
      "Avec « no », en cas de crash noyau ou coupure brutale de la VM, jusqu'à ~5 s d'écritures acquittées au client peuvent être perdues (le pool ZFS reste intègre).",
  },
  {
    key: "sync always",
    scope: "both",
    type: "bool",
    default: "no",
    category: "sync_aio",
    description: "Force un fsync après chaque écriture (seulement si strict sync = yes). Très lent sur RAIDZ sans SLOG.",
  },
  {
    key: "aio read size",
    scope: "both",
    type: "int",
    default: "1",
    category: "sync_aio",
    description: "Seuil en octets à partir duquel les lectures utilisent l'E/S asynchrone (1 = toutes les lectures, 0 = désactivé).",
  },
  {
    key: "aio write size",
    scope: "both",
    type: "int",
    default: "1",
    category: "sync_aio",
    description: "Seuil en octets à partir duquel les écritures utilisent l'E/S asynchrone (1 = toutes les écritures, 0 = désactivé).",
  },
  {
    key: "aio write behind",
    scope: "both",
    type: "string",
    default: "",
    category: "sync_aio",
    description: "Motifs de fichiers écrits en write-behind asynchrone (ex. « /*/ » ou « /*.tmp/ »).",
  },
  {
    key: "aio max threads",
    scope: "global",
    type: "int",
    default: "100",
    category: "sync_aio",
    description: "Nombre maximal de threads du pool asynchrone pthread par processus smbd.",
  },
  {
    key: "use sendfile",
    scope: "both",
    type: "bool",
    default: "no",
    category: "sync_aio",
    description: "Utilise sendfile() (zéro-copie noyau) pour les lectures non signées / non chiffrées.",
  },
  {
    key: "min receivefile size",
    scope: "global",
    type: "int",
    default: "0",
    category: "sync_aio",
    description: "Taille minimale (octets, ex. 16384) pour recevoir les écritures directement via splice() sans copie userspace.",
    warning: "Inactif si la signature ou le chiffrement SMB3 est exigé ; incompatible avec certains modules VFS.",
  },
  {
    key: "strict allocate",
    scope: "both",
    type: "bool",
    default: "no",
    category: "sync_aio",
    description: "Pré-alloue les blocs disque (fallocate). Inutile / contre-productif sur ZFS (copy-on-write).",
  },
  {
    key: "allocation roundup size",
    scope: "both",
    type: "int",
    default: "1048576",
    category: "sync_aio",
    description: "Arrondi de taille d'allocation annoncé aux clients Windows (octets ; 0 désactive l'arrondi).",
  },
  {
    key: "getwd cache",
    scope: "global",
    type: "bool",
    default: "yes",
    category: "sync_aio",
    description: "Met en cache getwd() pour réduire les appels système sur les arborescences profondes.",
  },
  {
    key: "stat cache",
    scope: "global",
    type: "bool",
    default: "yes",
    category: "sync_aio",
    description: "Cache des résolutions de noms insensibles à la casse.",
  },

  // ---------------------------------------------------------------- Performances SMB2/3 & Verrous
  {
    key: "server multi channel support",
    scope: "global",
    type: "bool",
    default: "yes",
    category: "performance",
    description: "Active le multicanal SMB3 (plusieurs connexions TCP parallèles par session).",
  },
  {
    key: "smb2 max read",
    scope: "global",
    type: "size",
    default: "8388608",
    category: "performance",
    description: "Taille max. d'une lecture SMB2/3 (octets ou suffixe, défaut 8 Mo).",
  },
  {
    key: "smb2 max write",
    scope: "global",
    type: "size",
    default: "8388608",
    category: "performance",
    description: "Taille max. d'une écriture SMB2/3 (octets ou suffixe, défaut 8 Mo).",
  },
  {
    key: "smb2 max trans",
    scope: "global",
    type: "size",
    default: "8388608",
    category: "performance",
    description: "Taille max. d'une transaction SMB2/3.",
  },
  {
    key: "smb2 max credits",
    scope: "global",
    type: "int",
    default: "8192",
    category: "performance",
    description: "Nombre maximal de requêtes simultanées en vol par connexion.",
  },
  {
    key: "smb2 leases",
    scope: "global",
    type: "bool",
    default: "yes",
    category: "performance",
    description: "Baux SMB2.1+ (cache client). Mettre à « no » en cas de cohabitation active avec NFSv4 sur les mêmes datasets.",
  },
  {
    key: "durable handles",
    scope: "both",
    type: "bool",
    default: "yes",
    category: "performance",
    description: "Reprise après micro-coupure réseau (exige oplocks/leases ; mettre à « no » avec NFSv4).",
  },
  {
    key: "oplocks",
    scope: "both",
    type: "bool",
    default: "yes",
    category: "performance",
    description: "Verrous opportunistes (cache local client). Mettre à « no » sur les partages aussi exportés en NFS.",
  },
  {
    key: "level2 oplocks",
    scope: "both",
    type: "bool",
    default: "yes",
    category: "performance",
    description: "Oplocks lecture partagée (cache lecture côté client).",
  },
  {
    key: "kernel oplocks",
    scope: "both",
    type: "bool",
    default: "no",
    category: "performance",
    description: "Coordination des oplocks via F_SETLEASE noyau (désactiver si fs.leases-enable = 0).",
  },
  {
    key: "kernel share modes",
    scope: "both",
    type: "bool",
    default: "yes",
    category: "performance",
    description: "Traduit les share modes SMB en verrous flock() noyau (mettre « no » en cohabitation NFS ou sur ZFS haute perf).",
  },
  {
    key: "posix locking",
    scope: "both",
    type: "bool",
    default: "yes",
    category: "performance",
    description: "Propage les verrous d'octets SMB vers fcntl() POSIX (mettre « no » si partage uniquement SMB ou conflits NFS).",
  },
  {
    key: "locking",
    scope: "both",
    type: "bool",
    default: "yes",
    category: "performance",
    description: "Active le mécanisme de verrous SMB interne (ne désactiver qu'en lecture seule).",
  },
  {
    key: "strict locking",
    scope: "both",
    type: "enum",
    default: "Auto",
    values: ["Auto", "yes", "no"],
    category: "performance",
    description: "Vérification stricte des verrous sur chaque lecture/écriture (Auto = seulement sans oplock).",
  },
  {
    key: "socket options",
    scope: "global",
    type: "string",
    default: "TCP_NODELAY",
    category: "performance",
    description: "Options TCP noyau (ex. TCP_NODELAY IPTOS_LOWDELAY ; ne pas fixer SO_RCVBUF/SO_SNDBUF sous Linux moderne).",
  },
  {
    key: "deadtime",
    scope: "global",
    type: "int",
    default: "0",
    category: "performance",
    description: "Minutes d'inactivité avant fermeture d'une connexion sans fichier ouvert (0 = jamais).",
  },
  {
    key: "keepalive",
    scope: "global",
    type: "int",
    default: "300",
    category: "performance",
    description: "Intervalle (secondes) des paquets keepalive TCP.",
  },
  {
    key: "max open files",
    scope: "global",
    type: "int",
    default: "16384",
    category: "performance",
    description: "Nombre maximal de descripteurs de fichiers ouverts par processus smbd.",
  },
  {
    key: "max smbd processes",
    scope: "global",
    type: "int",
    default: "0",
    category: "performance",
    description: "Nombre maximal de processus smbd simultanés (0 = illimité).",
  },
  {
    key: "max connections",
    scope: "share",
    type: "int",
    default: "0",
    category: "performance",
    description: "Connexions simultanées max. sur ce partage (0 = illimité).",
  },

  // ---------------------------------------------------------------- Modules VFS
  {
    key: "vfs objects",
    scope: "both",
    type: "vfs",
    default: "",
    values: [...SAMBA_VFS_MODULES],
    category: "vfs",
    description: "Chaîne de modules VFS actifs (l'ordre compte : ex. io_uring streams_xattr ou catia fruit streams_xattr).",
  },
  {
    key: "io_uring:sqpoll",
    scope: "both",
    type: "bool",
    default: "no",
    category: "vfs",
    description: "Active SQPOLL pour vfs_io_uring (réduit les syscalls mais consomme un cœur CPU en polling).",
  },
  {
    key: "io_uring:num_entries",
    scope: "both",
    type: "int",
    default: "128",
    category: "vfs",
    description: "Taille de la file de soumission vfs_io_uring (puissance de 2, ex. 128 ou 256).",
  },
  {
    key: "shadow:snapdir",
    scope: "share",
    type: "string",
    default: ".zfs/snapshot",
    category: "vfs",
    description: "Dossier des snapshots pour shadow_copy2 (ZFS : .zfs/snapshot).",
  },
  {
    key: "shadow:sort",
    scope: "share",
    type: "enum",
    default: "desc",
    values: ["desc", "asc"],
    category: "vfs",
    description: "Ordre de tri des snapshots shadow_copy2.",
  },
  {
    key: "shadow:format",
    scope: "share",
    type: "string",
    default: "%Y-%m-%d-%H%M%S",
    category: "vfs",
    description: "Format strftime des noms de snapshots ZFS pour « Versions précédentes » Windows.",
  },
  {
    key: "shadow:localtime",
    scope: "share",
    type: "bool",
    default: "yes",
    category: "vfs",
    description: "Interprète les horodatages de snapshots en heure locale plutôt qu'en UTC.",
  },
  {
    key: "recycle:repository",
    scope: "share",
    type: "string",
    default: ".recycle/%U",
    category: "vfs",
    description: "Dossier de corbeille réseau (module vfs_recycle).",
  },
  {
    key: "recycle:keeptree",
    scope: "share",
    type: "bool",
    default: "yes",
    category: "vfs",
    description: "Conserve l'arborescence d'origine dans la corbeille vfs_recycle.",
  },
  {
    key: "recycle:versions",
    scope: "share",
    type: "bool",
    default: "yes",
    category: "vfs",
    description: "Conserve plusieurs versions d'un même fichier supprimé dans vfs_recycle.",
  },
  {
    key: "recycle:maxsize",
    scope: "share",
    type: "int",
    default: "0",
    category: "vfs",
    description: "Taille max. (octets) d'un fichier envoyé en corbeille (0 = illimité).",
  },
  {
    key: "recycle:exclude",
    scope: "share",
    type: "string",
    default: "*.tmp|*.temp|~$*",
    category: "vfs",
    description: "Motifs de fichiers supprimés directement sans passer par vfs_recycle.",
  },
  {
    key: "full_audit:prefix",
    scope: "share",
    type: "string",
    default: "%u|%I|%m|%S",
    category: "vfs",
    description: "Préfixe des journaux vfs_full_audit.",
  },
  {
    key: "full_audit:success",
    scope: "share",
    type: "string",
    default: "connect disconnect openat renameat unlinkat",
    category: "vfs",
    description: "Opérations réussies tracées par vfs_full_audit.",
  },
  {
    key: "full_audit:failure",
    scope: "share",
    type: "string",
    default: "connect",
    category: "vfs",
    description: "Opérations en échec tracées par vfs_full_audit.",
  },
  {
    key: "full_audit:facility",
    scope: "share",
    type: "string",
    default: "local5",
    category: "vfs",
    description: "Facilité syslog pour vfs_full_audit.",
  },
  {
    key: "full_audit:priority",
    scope: "share",
    type: "enum",
    default: "notice",
    values: ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"],
    category: "vfs",
    description: "Priorité syslog pour vfs_full_audit.",
  },

  // ---------------------------------------------------------------- Sécurité & Protocole
  {
    key: "server min protocol",
    scope: "global",
    type: "enum",
    default: "SMB2_02",
    values: PROTOCOLS,
    category: "security",
    description: "Dialecte SMB minimal accepté (recommandé : SMB2_10 ou SMB3_00).",
  },
  {
    key: "server max protocol",
    scope: "global",
    type: "enum",
    default: "SMB3_11",
    values: PROTOCOLS,
    category: "security",
    description: "Dialecte SMB maximal annoncé.",
  },
  {
    key: "server signing",
    scope: "global",
    type: "enum",
    default: "default",
    values: ["default", "auto", "mandatory", "disabled"],
    category: "security",
    description: "Signature des paquets SMB (« disabled » ou « auto » réduit la charge CPU sur LAN privé).",
  },
  {
    key: "server smb encrypt",
    scope: "global",
    type: "enum",
    default: "default",
    values: ["default", "desired", "required", "off"],
    category: "security",
    description: "Chiffrement SMB3 global (« off » évite le surcoût CPU sur LAN de confiance).",
  },
  {
    key: "smb encrypt",
    scope: "share",
    type: "enum",
    default: "default",
    values: ["default", "desired", "required", "off"],
    category: "security",
    description: "Chiffrement SMB3 spécifique à ce partage.",
  },
  {
    key: "security",
    scope: "global",
    type: "enum",
    default: "user",
    values: ["user", "ads", "domain"],
    category: "security",
    description: "Mode d'authentification Samba (user = comptes locaux / standalone).",
  },
  {
    key: "server role",
    scope: "global",
    type: "enum",
    default: "standalone server",
    values: ["standalone server", "member server", "active directory domain controller"],
    category: "security",
    description: "Rôle du serveur Samba.",
  },
  {
    key: "passdb backend",
    scope: "global",
    type: "string",
    default: "tdbsam",
    category: "security",
    description: "Base de mots de passe utilisateurs (tdbsam par défaut).",
  },
  {
    key: "map to guest",
    scope: "global",
    type: "enum",
    default: "Never",
    values: ["Never", "Bad User", "Bad Password", "Bad Uid"],
    category: "security",
    description: "Comportement face à un compte inconnu (« Never » recommandé hors partages publics).",
  },
  {
    key: "guest account",
    scope: "both",
    type: "string",
    default: "nobody",
    category: "security",
    description: "Compte Unix utilisé pour les connexions invitées.",
  },
  {
    key: "restrict anonymous",
    scope: "global",
    type: "enum",
    default: "0",
    values: ["0", "1", "2"],
    category: "security",
    description: "2 bloque totalement l'énumération anonyme sur IPC$.",
  },
  {
    key: "ntlm auth",
    scope: "global",
    type: "enum",
    default: "ntlmv2-only",
    values: ["ntlmv2-only", "disabled", "mschapv2-and-ntlmv2-only", "yes"],
    category: "security",
    description: "Politique d'authentification NTLM.",
  },
  {
    key: "obey pam restrictions",
    scope: "global",
    type: "bool",
    default: "no",
    category: "security",
    description: "Respecte les restrictions de compte et de session PAM.",
  },

  // ---------------------------------------------------------------- Réseau & Identité
  {
    key: "netbios name",
    scope: "global",
    type: "string",
    default: "",
    category: "network",
    description: "Nom NetBIOS annoncé (ex. R710).",
  },
  {
    key: "interfaces",
    scope: "global",
    type: "list",
    default: "",
    category: "network",
    description: "Interfaces ou sous-réseaux écoutés (ex. « enp1s0 lo » ou « enp1s0;capability=RSS,speed=10000000000 »).",
  },
  {
    key: "bind interfaces only",
    scope: "global",
    type: "bool",
    default: "no",
    category: "network",
    description: "Restreint strictement l'écoute aux interfaces listées dans « interfaces ».",
  },
  {
    key: "smb ports",
    scope: "global",
    type: "string",
    default: "445 139",
    category: "network",
    description: "Ports TCP écoutés (ex. « 445 » pour couper NetBIOS 139).",
  },
  {
    key: "hosts allow",
    scope: "both",
    type: "list",
    default: "",
    category: "network",
    description: "Adresses ou sous-réseaux autorisés (ex. « 192.168.0.0/24 127.0.0.1 »).",
  },
  {
    key: "hosts deny",
    scope: "both",
    type: "list",
    default: "",
    category: "network",
    description: "Adresses ou sous-réseaux refusés (ex. « ALL » combiné avec hosts allow).",
  },
  {
    key: "disable netbios",
    scope: "global",
    type: "bool",
    default: "no",
    category: "network",
    description: "Désactive NetBIOS over TCP/IP (recommandé en SMB3 pur avec wsdd2 / Avahi).",
  },
  {
    key: "multicast dns register",
    scope: "global",
    type: "bool",
    default: "yes",
    category: "network",
    description: "Annonce automatique du service SMB via Avahi / mDNS.",
  },
  {
    key: "dns proxy",
    scope: "global",
    type: "bool",
    default: "yes",
    category: "network",
    description: "Résolution DNS des noms NetBIOS par nmbd.",
  },

  // ---------------------------------------------------------------- Contrôle d'accès (partage)
  {
    key: "valid users",
    scope: "share",
    type: "list",
    default: "",
    category: "access",
    description: "Utilisateurs ou @groupes autorisés à se connecter au partage.",
  },
  {
    key: "invalid users",
    scope: "share",
    type: "list",
    default: "",
    category: "access",
    description: "Utilisateurs ou @groupes toujours refusés (prioritaire sur valid users).",
  },
  {
    key: "read list",
    scope: "share",
    type: "list",
    default: "",
    category: "access",
    description: "Utilisateurs forcés en lecture seule même si read only = no.",
  },
  {
    key: "write list",
    scope: "share",
    type: "list",
    default: "",
    category: "access",
    description: "Utilisateurs autorisés en écriture même si read only = yes.",
  },
  {
    key: "admin users",
    scope: "share",
    type: "list",
    default: "",
    category: "access",
    description: "Utilisateurs disposant des privilèges root sur ce partage.",
  },
  {
    key: "force user",
    scope: "share",
    type: "string",
    default: "",
    category: "access",
    description: "Force toutes les opérations disque sous cet utilisateur Unix.",
  },
  {
    key: "force group",
    scope: "share",
    type: "string",
    default: "",
    category: "access",
    description: "Force le groupe Unix effectif (préfixe « +groupe » = uniquement si membre).",
  },
  {
    key: "access based share enum",
    scope: "both",
    type: "bool",
    default: "no",
    category: "access",
    description: "Masque dans la liste des partages ceux que l'utilisateur n'a pas le droit d'ouvrir.",
  },
  {
    key: "hide unreadable",
    scope: "share",
    type: "bool",
    default: "no",
    category: "access",
    description: "Cache les fichiers/dossiers que l'utilisateur ne peut pas lire.",
  },
  {
    key: "hide unwriteable files",
    scope: "share",
    type: "bool",
    default: "no",
    category: "access",
    description: "Cache les fichiers sur lesquels l'utilisateur n'a pas le droit d'écrire.",
  },
  {
    key: "hide dot files",
    scope: "share",
    type: "bool",
    default: "yes",
    category: "access",
    description: "Marque les fichiers commençant par « . » avec l'attribut DOS caché.",
  },
  {
    key: "hide special files",
    scope: "share",
    type: "bool",
    default: "no",
    category: "access",
    description: "Masque les sockets, FIFO et périphériques.",
  },
  {
    key: "hide files",
    scope: "share",
    type: "string",
    default: "",
    category: "access",
    description: "Motifs de fichiers cachés (ex. « /.zfs/$RECYCLE.BIN/ »).",
  },
  {
    key: "veto files",
    scope: "share",
    type: "string",
    default: "",
    category: "access",
    description: "Motifs de fichiers totalement inaccessibles (format /motif1/motif2/).",
  },
  {
    key: "delete veto files",
    scope: "share",
    type: "bool",
    default: "no",
    category: "access",
    description: "Autorise la suppression d'un dossier ne contenant que des fichiers interdits par veto files.",
  },

  // ---------------------------------------------------------------- Permissions Unix, ACL & DOS
  {
    key: "create mask",
    scope: "share",
    type: "octal",
    default: "0744",
    category: "unix_acl",
    description: "Masque ET binaire appliqué aux nouveaux fichiers (ex. 0664 ou 0775).",
  },
  {
    key: "directory mask",
    scope: "share",
    type: "octal",
    default: "0755",
    category: "unix_acl",
    description: "Masque ET binaire appliqué aux nouveaux dossiers (ex. 0775 ou 2775).",
  },
  {
    key: "force create mode",
    scope: "share",
    type: "octal",
    default: "0000",
    category: "unix_acl",
    description: "Bits minimums (OU binaire) forcés sur chaque nouveau fichier.",
  },
  {
    key: "force directory mode",
    scope: "share",
    type: "octal",
    default: "0000",
    category: "unix_acl",
    description: "Bits minimums (OU binaire) forcés sur chaque nouveau dossier (ex. 2770 pour setgid).",
  },
  {
    key: "inherit acls",
    scope: "share",
    type: "bool",
    default: "no",
    category: "unix_acl",
    description: "Propage les ACL POSIX par défaut du dossier parent.",
  },
  {
    key: "inherit owner",
    scope: "share",
    type: "enum",
    default: "no",
    values: ["no", "windows and unix", "unix only"],
    category: "unix_acl",
    description: "Les nouveaux objets héritent du propriétaire du dossier parent.",
  },
  {
    key: "nt acl support",
    scope: "share",
    type: "bool",
    default: "yes",
    category: "unix_acl",
    description: "Active la traduction / gestion des ACL Windows NT.",
  },
  {
    key: "map acl inherit",
    scope: "share",
    type: "bool",
    default: "no",
    category: "unix_acl",
    description: "Stocke les drapeaux d'héritage Windows ACL dans les attributs étendus (recommandé avec acl_xattr).",
  },
  {
    key: "acl_xattr:ignore system acls",
    scope: "share",
    type: "bool",
    default: "no",
    category: "unix_acl",
    description: "Si « yes », Samba se fie uniquement à security.NTACL (attention : casse la cohérence avec NFS/Unix).",
  },
  {
    key: "acl_xattr:default acl style",
    scope: "share",
    type: "enum",
    default: "posix",
    values: ["posix", "windows", "everyone"],
    category: "unix_acl",
    description: "Style d'ACL synthétisée quand security.NTACL est absent.",
  },
  {
    key: "store dos attributes",
    scope: "both",
    type: "bool",
    default: "yes",
    category: "unix_acl",
    description: "Stocke les attributs DOS (caché, archive, lecture seule) dans user.DOSATTRIB (xattr=sa sur ZFS).",
  },
  {
    key: "ea support",
    scope: "both",
    type: "bool",
    default: "yes",
    category: "unix_acl",
    description: "Expose les attributs étendus (xattrs) aux clients SMB.",
  },
  {
    key: "dos filemode",
    scope: "share",
    type: "bool",
    default: "no",
    category: "unix_acl",
    description: "Autorise un utilisateur ayant le droit d'écriture à modifier les permissions d'un fichier.",
  },
  {
    key: "delete readonly",
    scope: "share",
    type: "bool",
    default: "no",
    category: "unix_acl",
    description: "Autorise la suppression de fichiers marqués en lecture seule.",
  },
  {
    key: "smb3 unix extensions",
    scope: "global",
    type: "bool",
    default: "no",
    category: "unix_acl",
    description: "Active les extensions POSIX SMB 3.1.1 (pour clients Linux mount.cifs -o posix).",
  },

  // ---------------------------------------------------------------- macOS (vfs_fruit)
  {
    key: "fruit:aapl",
    scope: "global",
    type: "bool",
    default: "yes",
    category: "macos",
    description: "Active les extensions SMB2 AAPL pour macOS (nécessite vfs_fruit).",
  },
  {
    key: "fruit:model",
    scope: "global",
    type: "string",
    default: "MacSamba",
    category: "macos",
    description: "Icône/modèle annoncé au Finder macOS (ex. Xserve, MacPro7,1, TimeCapsule8,119).",
  },
  {
    key: "fruit:metadata",
    scope: "both",
    type: "enum",
    default: "netatalk",
    values: ["stream", "netatalk"],
    category: "macos",
    description: "« stream » stocke les métadonnées Finder en xattrs (évite les fichiers ._).",
  },
  {
    key: "fruit:resource",
    scope: "both",
    type: "enum",
    default: "file",
    values: ["stream", "file", "xattr"],
    category: "macos",
    description: "Stockage des resource forks macOS.",
  },
  {
    key: "fruit:encoding",
    scope: "both",
    type: "enum",
    default: "private",
    values: ["native", "private"],
    category: "macos",
    description: "« native » évite le ré-encodage propriétaire des caractères spéciaux.",
  },
  {
    key: "fruit:nfs_aces",
    scope: "both",
    type: "bool",
    default: "yes",
    category: "macos",
    description: "Mettre « no » pour éviter les erreurs de permissions chmod depuis macOS.",
  },
  {
    key: "fruit:zero_file_id",
    scope: "both",
    type: "bool",
    default: "no",
    category: "macos",
    description: "Recommandé « yes » sur ZFS / multi-datasets pour éviter les collisions d'inodes dans le Finder.",
  },
  {
    key: "fruit:veto_appledouble",
    scope: "both",
    type: "bool",
    default: "yes",
    category: "macos",
    description: "Interdit la création directe de fichiers ._ AppleDouble.",
  },
  {
    key: "fruit:wipe_intentionally_left_blank_rfork",
    scope: "both",
    type: "bool",
    default: "no",
    category: "macos",
    description: "Nettoie les resource forks vides créés par macOS.",
  },
  {
    key: "fruit:delete_empty_adfiles",
    scope: "both",
    type: "bool",
    default: "no",
    category: "macos",
    description: "Supprime automatiquement les fichiers AppleDouble vides.",
  },
  {
    key: "fruit:time machine",
    scope: "share",
    type: "bool",
    default: "no",
    category: "macos",
    description: "Annonce le partage comme cible Time Machine macOS.",
  },
  {
    key: "fruit:time machine max size",
    scope: "share",
    type: "size",
    default: "",
    category: "macos",
    description: "Quota maximal annoncé à Time Machine (ex. 2T, 500G).",
  },

  // ---------------------------------------------------------------- Liens, Casse & Noms
  {
    key: "follow symlinks",
    scope: "share",
    type: "bool",
    default: "yes",
    category: "links_names",
    description: "Suivre les liens symboliques à l'intérieur du partage.",
  },
  {
    key: "wide links",
    scope: "share",
    type: "bool",
    default: "no",
    category: "links_names",
    description: "Autorise les liens symboliques pointant hors du partage (exige allow insecure wide links = yes).",
  },
  {
    key: "allow insecure wide links",
    scope: "global",
    type: "bool",
    default: "no",
    category: "links_names",
    description: "Autorise l'option wide links sur les partages.",
  },
  {
    key: "case sensitive",
    scope: "both",
    type: "enum",
    default: "auto",
    values: ["auto", "yes", "no"],
    category: "links_names",
    description: "Sensibilité à la casse (« yes » accélère fortement les gros dossiers sur clients Linux/ZFS).",
  },
  {
    key: "preserve case",
    scope: "both",
    type: "bool",
    default: "yes",
    category: "links_names",
    description: "Conserve la casse exacte des nouveaux fichiers.",
  },
  {
    key: "short preserve case",
    scope: "both",
    type: "bool",
    default: "yes",
    category: "links_names",
    description: "Conserve la casse des noms courts 8.3.",
  },
  {
    key: "mangled names",
    scope: "both",
    type: "enum",
    default: "yes",
    values: ["yes", "no", "illegal"],
    category: "links_names",
    description: "« no » désactive la génération de noms courts DOS 8.3 (plus rapide sur gros répertoires).",
  },

  // ---------------------------------------------------------------- Journaux & Impression
  {
    key: "logging",
    scope: "global",
    type: "enum",
    default: "file",
    values: ["file", "systemd", "syslog", "syslog@1 file"],
    category: "logging",
    description: "Destination des journaux Samba (« systemd » s'intègre directement dans journalctl).",
  },
  {
    key: "log file",
    scope: "global",
    type: "string",
    default: "/var/log/samba/log.%m",
    category: "logging",
    description: "Fichier de log par client ou global.",
  },
  {
    key: "max log size",
    scope: "global",
    type: "int",
    default: "1000",
    category: "logging",
    description: "Taille maximale d'un fichier de log en Ko avant rotation.",
  },
  {
    key: "load printers",
    scope: "global",
    type: "bool",
    default: "no",
    category: "logging",
    description: "Mettre « no » sur un NAS pur pour ne pas charger CUPS/imprimantes.",
  },
  {
    key: "disable spoolss",
    scope: "global",
    type: "bool",
    default: "yes",
    category: "logging",
    description: "Désactive le serveur d'impression RPC SPOOLSS (recommandé sur un NAS).",
  },
  {
    key: "printing",
    scope: "global",
    type: "enum",
    default: "bsd",
    values: ["bsd", "cups", "sysv", "lprng"],
    category: "logging",
    description: "Système d'impression (bsd + printcap name = /dev/null coupe l'impression).",
  },
  {
    key: "printcap name",
    scope: "global",
    type: "string",
    default: "/dev/null",
    category: "logging",
    description: "« /dev/null » évite les erreurs CUPS sur un serveur sans imprimante.",
  },
];

export function normalizeSambaKey(key: string): string {
  return key.toLowerCase().replace(/[\s_]+/g, "");
}

const byNormalized = new Map<string, SambaParam>(
  sambaParams.map((p) => [normalizeSambaKey(p.key), p])
);

export function findSambaParam(key: string): SambaParam | undefined {
  return byNormalized.get(normalizeSambaKey(key));
}

export function sambaParamsFor(scope: "global" | "share"): SambaParam[] {
  return sambaParams.filter((p) => p.scope === scope || p.scope === "both");
}

/** Valide une valeur Samba et retourne un avertissement éventuel. */
export function sambaValueWarning(
  p: SambaParam,
  rawValue: string | undefined,
  allOptions?: Record<string, string>
): string | undefined {
  const v = (rawValue ?? "").trim();
  if (!v) return undefined;
  if (p.type === "octal" && !/^0?[0-7]{3,4}$/.test(v)) {
    return "Mode octal attendu (ex. 0664, 0775 ou 2775).";
  }
  if (p.type === "int" && !/^\d+$/.test(v)) {
    return "Entier positif attendu.";
  }
  if (p.type === "size" && !/^\d+\s*[kmgtpe]?i?b?$/i.test(v)) {
    return "Taille attendue (ex. 8388608 ou 8MB).";
  }
  if (
    ["valid users", "invalid users", "read list", "write list", "admin users", "force user", "force group"].includes(
      p.key
    ) &&
    v.includes("/")
  ) {
    return "Nom d'utilisateur ou @groupe attendu, pas un chemin de dossier.";
  }
  if (p.key === "strict sync" && /^(no|false|0|off)$/i.test(v)) {
    return "Mode asynchrone actif : gain important sur ZFS sans SLOG, mais risque de perdre ~5 s d'écritures en vol en cas de crash brutal.";
  }
  if (p.key === "min receivefile size" && Number(v) > 0) {
    const enc = (allOptions?.["server smb encrypt"] ?? allOptions?.["smb encrypt"] ?? "").toLowerCase();
    if (enc === "required" || enc === "mandatory") {
      return "min receivefile size est inactif lorsque le chiffrement SMB3 est exigé (required).";
    }
  }
  return undefined;
}

export interface SambaPreset {
  id: string;
  label: string;
  scope: SambaScope;
  description: string;
  warning?: string;
  values: Record<string, string>;
  /** Modules à ajouter dans vfs objects sans écraser les autres */
  addVfs?: string[];
}

export const sambaPresets: SambaPreset[] = [
  {
    id: "zfs-async-strict-sync-no",
    label: "Test Async / ZFS (strict sync = no + AIO + io_uring)",
    scope: "both",
    description:
      "Ignore les fsync/SMB2_FLUSH pour laisser ZFS grouper les écritures en TXG, active AIO (1 octet) et ajoute vfs_io_uring.",
    warning: "Pour test / benchmark ou données non critiques : risque de perte des ~5 dernières secondes en cas de crash brutal.",
    values: {
      "strict sync": "no",
      "sync always": "no",
      "aio read size": "1",
      "aio write size": "1",
      "use sendfile": "yes",
    },
    addVfs: ["io_uring"],
  },
  {
    id: "zfs-strict-sync-safe",
    label: "Retour Sync strict (strict sync = yes)",
    scope: "both",
    description: "Réactive l'exécution stricte des fsync/SMB2_FLUSH (comportement sûr par défaut de Samba).",
    values: {
      "strict sync": "yes",
    },
  },
  {
    id: "dual-nfs-safe",
    label: "Cohabitation NFSv4 + ZFS sûre",
    scope: "both",
    description: "Désactive leases/oplocks/verrous noyau pour éviter les blocages ou caches incohérents avec NFSv4.",
    values: {
      "smb2 leases": "no",
      "durable handles": "no",
      oplocks: "no",
      "level2 oplocks": "no",
      "kernel oplocks": "no",
      "kernel share modes": "no",
      "posix locking": "no",
    },
  },
  {
    id: "lan-10g-perf",
    label: "Performance LAN 10G/25G (SMB3 multicanal + 8 Mo)",
    scope: "global",
    description: "Multicanal SMB3, blocs 8 Mo, 8192 crédits, désactive NetBIOS/impression et journaux systemd.",
    values: {
      "server multi channel support": "yes",
      "smb2 max read": "8388608",
      "smb2 max write": "8388608",
      "smb2 max trans": "8388608",
      "smb2 max credits": "8192",
      "server min protocol": "SMB2_10",
      "disable netbios": "yes",
      "smb ports": "445",
      "load printers": "no",
      "disable spoolss": "yes",
    },
  },
];

/** Applique un préréglage de manière immuable (retourne un nouvel objet Record<string, string>). */
export function applySambaPreset(
  current: Record<string, string>,
  preset: SambaPreset,
  scope: "global" | "share"
): Record<string, string> {
  const next: Record<string, string> = { ...current };
  for (const [key, value] of Object.entries(preset.values)) {
    const meta = findSambaParam(key);
    if (meta && meta.scope !== "both" && meta.scope !== scope) continue;
    next[key] = value;
  }
  if (preset.addVfs?.length) {
    const existingKey = Object.keys(next).find((k) => normalizeSambaKey(k) === "vfsobjects") ?? "vfs objects";
    const modules = (next[existingKey] ?? "").split(/[\s,]+/).filter(Boolean);
    for (const mod of preset.addVfs) {
      if (!modules.includes(mod)) modules.push(mod);
    }
    next[existingKey] = modules.join(" ");
  }
  return next;
}
