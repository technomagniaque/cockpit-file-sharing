/**
 * Garde-fous communs aux écritures de configuration Samba faites en root
 * (restauration de backup, import XigmaNAS, bascule ksmbd → Samba).
 *
 * Samba exécute certaines directives comme des commandes shell, souvent en root
 * (root preexec, add user script, print command, magic script…). Une configuration
 * venue de l'extérieur (backup téléversé, XML XigmaNAS) qui en contient permettrait
 * d'exécuter n'importe quoi sur le NAS. On les détecte ici pour exiger une confirmation
 * explicite qui les nomme une par une.
 */
import { parseIni } from "@/tabs/ksmbd/ini";

export interface DangerousDirective {
  section: string;
  key: string;
  value: string;
  reason: string;
}

/** Normalise un nom de paramètre Samba : minuscules, sans espaces ni « _ ». */
export function normalizeSambaParam(key: string): string {
  return key.toLowerCase().replace(/[\s_]+/g, "");
}

/** Paramètres qui exécutent une commande et dont le nom ne finit pas par command/script/program. */
const EXEC_PARAMS = new Set([
  "preexec",
  "exec",
  "postexec",
  "rootpreexec",
  "rootpostexec",
  "panicaction",
  "magicscript",
  "magicoutput",
]);

/** Paramètres qui chargent un autre fichier de configuration (contournerait la vérification). */
const INCLUDE_PARAMS = new Set(["include", "configfile", "configbackend"]);

/**
 * Paramètres qui chargent des modules Samba (.so). Un nom contenant « / » désigne un
 * fichier quelconque : selon la version de Samba, il peut être chargé tel quel dans
 * smbd (root), donc exécuter du code arbitraire.
 */
const MODULE_PARAMS = new Set(["vfsobjects", "vfsobject", "preloadmodules", "passdbbackend", "authmethods"]);
const isModuleParam = (k: string) => MODULE_PARAMS.has(k) || (k.startsWith("idmapconfig") && k.endsWith("backend"));

/** « logon script » est un chemin côté client Windows : il n'est jamais exécuté par le NAS. */
const CLIENT_SIDE = new Set(["logonscript"]);

/** Rend la raison si la directive est dangereuse, sinon undefined. */
export function dangerousReason(key: string, value: string): string | undefined {
  const k = normalizeSambaParam(key);
  if (CLIENT_SIDE.has(k)) return undefined;
  if (EXEC_PARAMS.has(k)) return "exécute une commande sur le NAS";
  if (k.endsWith("command") || k.endsWith("script") || k.endsWith("program")) {
    return "exécute une commande sur le NAS";
  }
  // « tdbsam:/var/lib/samba/private/passdb.tdb » : le chemin après « : » est un argument, pas un module
  if (isModuleParam(k) && value.split(/[\s,]+/).some((m) => m.split(":")[0]!.includes("/"))) {
    return "charge un module depuis un chemin de fichier : code arbitraire dans smbd (root)";
  }
  if (INCLUDE_PARAMS.has(k)) {
    const v = value.trim().toLowerCase();
    if (k === "include" && v === "registry") return undefined;
    if (k === "configbackend" && v === "file") return undefined;
    return "charge un autre fichier de configuration, qui échapperait à cette vérification";
  }
  return undefined;
}

/** Liste toutes les directives dangereuses d'un texte smb.conf ou d'un export `net conf list`. */
export function findDangerousDirectives(text: string | null | undefined): DangerousDirective[] {
  if (!text || !text.trim()) return [];
  const out: DangerousDirective[] = [];
  for (const sec of parseIni(text, "samba").sections) {
    for (const e of sec.entries) {
      const reason = dangerousReason(e.key, e.value);
      if (reason) out.push({ section: sec.name, key: e.key, value: e.value, reason });
    }
  }
  return out;
}

/** Texte lisible pour une boîte de confirmation ou un message d'erreur. */
export function describeDangerous(list: DangerousDirective[]): string {
  return list.map((d) => `[${d.section}] ${d.key} = ${d.value} (${d.reason})`).join("\n");
}

/** Dossier de travail root privé : jamais de nom prévisible dans /tmp (attaque par lien symbolique). */
export const WORK_ROOT = "/run/cockpit-file-sharing";

/** Script : crée un dossier de travail 0700 unique sous WORK_ROOT et affiche son chemin. */
export const MAKE_WORKDIR_SCRIPT = String.raw`
set -e
umask 077
mkdir -p -- "$1"
chown root:root -- "$1" 2>/dev/null || true
chmod 0700 -- "$1"
mktemp -d -- "$1/work.XXXXXXXXXX"
`;

/** Script : supprime un dossier de travail, seulement s'il est bien sous WORK_ROOT/work.* */
export const REMOVE_WORKDIR_SCRIPT = String.raw`
case "$1" in
  "$2"/work.*) rm -rf -- "$1" ;;
  *) echo "dossier de travail refusé : $1" >&2; exit 1 ;;
esac
`;

/**
 * Fonction shell `stop_verify <unité>` : arrête un service SMB et vérifie qu'il est vraiment
 * arrêté et que le port 445 est libre (jusqu'à 10 s). Code 0 seulement si les deux sont vrais.
 * Pour ksmbd, le serveur est dans le noyau : ksmbd.control --shutdown arrête ses fils.
 * À inclure dans un script plus grand (voir STOP_AND_VERIFY_SCRIPT).
 */
export const STOP_VERIFY_FN = String.raw`
stop_verify() {
  sv_unit="$1"
  systemctl stop "$sv_unit" 2>/dev/null
  if [ "$sv_unit" = "ksmbd.service" ] && command -v ksmbd.control >/dev/null 2>&1; then
    ksmbd.control --shutdown 2>/dev/null
  fi
  sv_i=0
  while [ "$sv_i" -lt 20 ]; do
    if ! systemctl is-active --quiet "$sv_unit" 2>/dev/null \
       && [ -z "$(ss -Htln 'sport = :445' 2>/dev/null)" ]; then
      return 0
    fi
    sleep 0.5
    sv_i=$((sv_i + 1))
  done
  echo "$sv_unit n'est pas arrêté ou le port 445 est encore occupé : $(systemctl is-active "$sv_unit" 2>/dev/null) / $(ss -Htlnp 'sport = :445' 2>/dev/null | tr '\n' ' ')" >&2
  return 1
}
`;

/** Script autonome : $1 = unité systemd à arrêter (ksmbd.service, smbd.service…). */
export const STOP_AND_VERIFY_SCRIPT = String.raw`
export PATH="$PATH:/usr/sbin:/sbin"
` + STOP_VERIFY_FN + String.raw`
stop_verify "$1"
`;
