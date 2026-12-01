/**
 * Sauvegardes locales portables des configurations Samba + ksmbd sur le NAS.
 *
 * Stockage local : /var/lib/cockpit-file-sharing/backups/<id>.json (0700 / 0600 root).
 * Contient UNIQUEMENT la configuration (smb.conf, registre `net conf list`, ksmbd.conf)
 * et les métadonnées (date, nom, raison, moteur actif).
 * Ne sauvegarde JAMAIS les bases de mots de passe (ksmbdpwd.db, passdb.tdb, secrets.tdb).
 */
import { BashCommand, File, server as defaultServer, unwrap, type Server } from "@45drives/houston-common-lib";
import { KSMBD_CONF, type RunResult } from "@/tabs/ksmbd/ksmbd-manager";
import { parseIni } from "@/tabs/ksmbd/ini";
import type { SmbBackend } from "./smb-backend-switcher";
import {
  describeDangerous,
  findDangerousDirectives,
  MAKE_WORKDIR_SCRIPT,
  REMOVE_WORKDIR_SCRIPT,
  STOP_VERIFY_FN,
  WORK_ROOT,
  type DangerousDirective,
} from "./smb-safety";

export const BACKUPS_DIR = "/var/lib/cockpit-file-sharing/backups";
export const BACKUP_SCHEMA_VERSION = 1 as const;
export const MAX_BACKUP_JSON_BYTES = 2 * 1024 * 1024; // 2 Mo

export type BackupReason = "manual" | "auto-before-switch" | "auto-before-restore" | "uploaded";

export interface SmbConfigBackupBundle {
  schemaVersion: typeof BACKUP_SCHEMA_VERSION;
  id: string;
  name: string;
  reason: BackupReason;
  createdAt: string;
  hostname: string;
  activeBackend: SmbBackend | "both" | "none";
  smbConfPath: string;
  ksmbdConfPath: string;
  samba: {
    smbConf: string | null;
    registryConf: string | null;
  };
  ksmbd: {
    ksmbdConf: string | null;
  };
}

export interface SmbConfigBackupSummary {
  id: string;
  name: string;
  reason: BackupReason;
  createdAt: string;
  hostname: string;
  activeBackend: SmbBackend | "both" | "none";
  hasSambaConf: boolean;
  hasSambaRegistry: boolean;
  hasKsmbdConf: boolean;
  sizeBytes: number;
}

export interface CreateBackupOptions {
  name?: string;
  reason?: BackupReason;
  smbConfPath?: string;
  ksmbdConfPath?: string;
}

export interface RestoreBackupOptions {
  restoreSamba: boolean;
  restoreKsmbd: boolean;
  /** Si true et que le backup indique samba ou ksmbd actif, bascule vers ce moteur */
  switchToBackupBackend: boolean;
  /** Si switchToBackupBackend est actif, applique aussi enable/disable au démarrage */
  persistAtBoot: boolean;
  /** Crée automatiquement un backup de l'état courant avant restauration (défaut: true) */
  autoBackupBeforeRestore?: boolean;
  /** smb.conf à écrire (défaut /etc/samba/smb.conf) ; jamais le chemin noté dans le backup */
  smbConfPath?: string;
  /** ksmbd.conf à écrire (défaut KSMBD_CONF) ; jamais le chemin noté dans le backup */
  ksmbdConfPath?: string;
  /**
   * Autorise la restauration de directives qui exécutent des commandes (root preexec, *script…).
   * Par défaut : refusé ; RestoreOutcome.dangerousDirectives liste ce qu'il faut confirmer.
   */
  allowDangerousDirectives?: boolean;
}

export interface RestoreOutcome {
  ok: boolean;
  backupId: string;
  preRestoreBackupId?: string;
  switchedTo?: SmbBackend;
  rolledBack: boolean;
  steps: string[];
  warnings: string[];
  error?: string;
  /** Directives dangereuses trouvées (restauration refusée tant qu'elles ne sont pas confirmées) */
  dangerousDirectives?: DangerousDirective[];
}

const SAFE_ID_RE = /^[A-Za-z0-9._-]{1,120}$/;

/** Vérifie qu'un identifiant de backup est sûr pour un nom de fichier unique (aucun path traversal). */
export function isSafeBackupId(id: string): boolean {
  if (!id || id === "." || id === ".." || id.includes("..")) return false;
  return SAFE_ID_RE.test(id);
}

/** Transforme un libellé libre en slug ASCII court et sûr pour un nom de fichier. */
export function slugifyBackupName(name: string): string {
  const cleaned = name
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
  return cleaned || "config";
}

/** Génère un ID horodaté triable chronologiquement et strictement sûr. */
export function makeBackupId(name: string, now: Date = new Date()): string {
  const iso = now.toISOString().replace(/\.\d{3}Z$/, "Z").replace(/[:]/g, "-");
  const slug = slugifyBackupName(name);
  const id = `${iso}_${slug}`;
  return id.slice(0, 120);
}

function asNullableString(v: unknown, field: string): string | null {
  if (v === null || v === undefined) return null;
  if (typeof v !== "string") throw new Error(`Champ invalide dans le backup : ${field}`);
  return v;
}

const VALID_REASONS = new Set<BackupReason>([
  "manual",
  "auto-before-switch",
  "auto-before-restore",
  "uploaded",
]);

const VALID_BACKENDS = new Set<SmbConfigBackupBundle["activeBackend"]>([
  "samba",
  "ksmbd",
  "both",
  "none",
]);

/**
 * Parse et valide strictement un fichier JSON de backup Samba/ksmbd.
 * Utilisé aussi bien à la lecture locale qu'à l'upload depuis le navigateur.
 */
export function parseBackupBundleJson(raw: string): SmbConfigBackupBundle {
  if (!raw || !raw.trim()) {
    throw new Error("Fichier de backup vide.");
  }
  if (raw.length > MAX_BACKUP_JSON_BYTES) {
    throw new Error("Le fichier de backup dépasse la taille maximale autorisée (2 Mo).");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (e: any) {
    throw new Error(`JSON de backup invalide : ${e?.message ?? String(e)}`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Structure de backup invalide (objet JSON attendu).");
  }
  const o = parsed as Record<string, unknown>;
  if (o.schemaVersion !== BACKUP_SCHEMA_VERSION) {
    throw new Error(`Version de format de backup non prise en charge : ${String(o.schemaVersion)}`);
  }
  const sambaObj = (o.samba && typeof o.samba === "object" && !Array.isArray(o.samba)
    ? (o.samba as Record<string, unknown>)
    : null);
  const ksmbdObj = (o.ksmbd && typeof o.ksmbd === "object" && !Array.isArray(o.ksmbd)
    ? (o.ksmbd as Record<string, unknown>)
    : null);

  if (!sambaObj && !ksmbdObj) {
    throw new Error("Le backup ne contient ni section samba ni section ksmbd.");
  }

  const samba = {
    smbConf: sambaObj ? asNullableString(sambaObj.smbConf, "samba.smbConf") : null,
    registryConf: sambaObj ? asNullableString(sambaObj.registryConf, "samba.registryConf") : null,
  };
  const ksmbd = {
    ksmbdConf: ksmbdObj ? asNullableString(ksmbdObj.ksmbdConf, "ksmbd.ksmbdConf") : null,
  };

  if (samba.smbConf === null && samba.registryConf === null && ksmbd.ksmbdConf === null) {
    throw new Error("Le backup ne contient aucun fichier de configuration (Samba et ksmbd tous vides).");
  }

  const rawName = typeof o.name === "string" && o.name.trim() ? o.name.trim().slice(0, 100) : "backup";
  const rawId = typeof o.id === "string" && isSafeBackupId(o.id) ? o.id : makeBackupId(rawName);
  const rawReason = typeof o.reason === "string" && VALID_REASONS.has(o.reason as BackupReason)
    ? (o.reason as BackupReason)
    : "manual";
  const rawBackend = typeof o.activeBackend === "string" && VALID_BACKENDS.has(o.activeBackend as any)
    ? (o.activeBackend as SmbConfigBackupBundle["activeBackend"])
    : "none";
  const createdAt = typeof o.createdAt === "string" && o.createdAt.trim()
    ? o.createdAt.trim()
    : new Date().toISOString();
  const hostname = typeof o.hostname === "string" ? o.hostname.trim().slice(0, 128) : "";
  const smbConfPath = typeof o.smbConfPath === "string" && o.smbConfPath.startsWith("/")
    ? o.smbConfPath
    : "/etc/samba/smb.conf";
  const ksmbdConfPath = typeof o.ksmbdConfPath === "string" && o.ksmbdConfPath.startsWith("/")
    ? o.ksmbdConfPath
    : KSMBD_CONF;

  return {
    schemaVersion: BACKUP_SCHEMA_VERSION,
    id: rawId,
    name: rawName,
    reason: rawReason,
    createdAt,
    hostname,
    activeBackend: rawBackend,
    smbConfPath,
    ksmbdConfPath,
    samba,
    ksmbd,
  };
}

/** Produit un résumé léger pour l'affichage en liste. */
export function summarizeBackupBundle(bundle: SmbConfigBackupBundle, sizeBytes = 0): SmbConfigBackupSummary {
  return {
    id: bundle.id,
    name: bundle.name,
    reason: bundle.reason,
    createdAt: bundle.createdAt,
    hostname: bundle.hostname,
    activeBackend: bundle.activeBackend,
    hasSambaConf: bundle.samba.smbConf !== null && bundle.samba.smbConf.trim().length > 0,
    hasSambaRegistry: bundle.samba.registryConf !== null && bundle.samba.registryConf.trim().length > 0,
    hasKsmbdConf: bundle.ksmbd.ksmbdConf !== null && bundle.ksmbd.ksmbdConf.trim().length > 0,
    sizeBytes,
  };
}

/** Sérialise un bundle de backup en JSON lisible. */
export function serializeBackupBundle(bundle: SmbConfigBackupBundle): string {
  return JSON.stringify(bundle, null, 2) + "\n";
}

/** Prépare un bundle importé par upload avec un nouvel ID horodaté et le motif `uploaded`. */
export function prepareUploadedBundle(
  rawJson: string,
  overrideName?: string,
  now: Date = new Date()
): SmbConfigBackupBundle {
  const parsed = parseBackupBundleJson(rawJson);
  const name = (overrideName?.trim() || parsed.name || "import").slice(0, 100);
  return {
    ...parsed,
    id: makeBackupId(`upload-${name}`, now),
    name,
    reason: "uploaded",
    createdAt: parsed.createdAt || now.toISOString(),
  };
}

export function backupReasonLabel(reason: BackupReason): string {
  switch (reason) {
    case "auto-before-switch":
      return "Auto (avant bascule)";
    case "auto-before-restore":
      return "Auto (avant restauration)";
    case "uploaded":
      return "Importé (upload)";
    default:
      return "Manuel";
  }
}

export class SmbConfigBackupManager {
  constructor(
    private server: Server = defaultServer,
    public readonly backupsDir: string = BACKUPS_DIR
  ) {}

  /** Exécute un script bash en root (surchargé dans les tests). */
  protected run(script: string, args: string[] = []): Promise<RunResult> {
    return unwrap(
      this.server
        .execute(new BashCommand(script, args, { superuser: "try" }), false)
        .map((p) => ({ code: p.exitStatus, out: p.getStdout(), err: p.getStderr() }))
    );
  }

  private backupPathFor(id: string): string {
    if (!isSafeBackupId(id)) {
      throw new Error(`Identifiant de backup invalide : ${id}`);
    }
    return `${this.backupsDir}/${id}.json`;
  }

  /** Écrit un fichier en root (surchargé dans les tests). */
  protected async writeFile(path: string, content: string): Promise<void> {
    await unwrap(
      new File(this.server, path)
        .create(true, { superuser: "try" })
        .andThen((f) => f.replace(content, { superuser: "try" }))
    );
  }

  private async makeWorkDir(): Promise<string> {
    const r = await this.run(MAKE_WORKDIR_SCRIPT, [WORK_ROOT]);
    const dir = r.out.trim();
    if (r.code !== 0 || !dir.startsWith(`${WORK_ROOT}/work.`)) {
      throw new Error(`Dossier de travail privé impossible à créer : ${r.err.trim() || dir}`);
    }
    return dir;
  }

  private async removeWorkDir(dir: string | undefined): Promise<void> {
    if (dir) await this.run(REMOVE_WORKDIR_SCRIPT, [dir, WORK_ROOT]);
  }

  private async writeBundleAtomic(bundle: SmbConfigBackupBundle): Promise<void> {
    const targetPath = this.backupPathFor(bundle.id);
    const tmpPath = `${targetPath}.tmp-${Date.now()}`;
    const mk = await this.run('install -d -m 0700 -- "$1"', [this.backupsDir]);
    if (mk.code !== 0) {
      throw new Error(`Impossible de créer ${this.backupsDir} : ${mk.err.trim()}`);
    }
    const content = serializeBackupBundle(bundle);
    const tmpFile = new File(this.server, tmpPath);
    await unwrap(
      tmpFile
        .create(true, { superuser: "try" })
        .andThen((f) => f.replace(content, { superuser: "try" }))
    );
    const mv = await this.run('chmod 0600 -- "$1" && mv -f -- "$1" "$2"', [tmpPath, targetPath]);
    if (mv.code !== 0) {
      await this.run('rm -f -- "$1"', [tmpPath]);
      throw new Error(`Écriture du backup impossible : ${mv.err.trim()}`);
    }
  }

  /** Capture l'état courant des configurations Samba + ksmbd et le stocke en local sur le NAS. */
  async createBackup(opts: CreateBackupOptions = {}): Promise<SmbConfigBackupBundle> {
    const smbConfPath = opts.smbConfPath || "/etc/samba/smb.conf";
    const ksmbdConfPath = opts.ksmbdConfPath || KSMBD_CONF;
    const reason: BackupReason = opts.reason ?? "manual";
    const name = (opts.name?.trim() || (reason === "auto-before-switch" ? "avant-bascule" : "instantané")).slice(0, 100);
    const now = new Date();
    const id = makeBackupId(name, now);

    // Lecture atomique de toutes les informations sans toucher aux mots de passe
    const r = await this.run(
      String.raw`
export PATH="$PATH:/usr/sbin:/sbin"
hn="$(hostname 2>/dev/null || true)"
unit="smbd.service"
if systemctl list-unit-files smb.service 2>/dev/null | grep -q '^smb\.service'; then
  if ! systemctl list-unit-files smbd.service 2>/dev/null | grep -q '^smbd\.service'; then
    unit="smb.service"
  fi
fi
s_act=0; systemctl is-active --quiet "$unit" 2>/dev/null && s_act=1
k_act=0; systemctl is-active --quiet ksmbd.service 2>/dev/null && k_act=1
if [ "$s_act" = 1 ] && [ "$k_act" = 1 ]; then active="both"
elif [ "$s_act" = 1 ]; then active="samba"
elif [ "$k_act" = 1 ]; then active="ksmbd"
else active="none"; fi

b64_file() {
  if [ -f "$1" ]; then
    printf '1:'
    base64 -w 0 -- "$1" 2>/dev/null || base64 -- "$1" | tr -d '\n'
  else
    printf '0:'
  fi
  printf '\n'
}

printf 'hostname=%s\n' "$hn"
printf 'active=%s\n' "$active"
printf 'smb_conf='; b64_file "$1"
printf 'ksmbd_conf='; b64_file "$2"
if command -v net >/dev/null 2>&1; then
  reg="$(net conf list 2>/dev/null || true)"
  if [ -n "$reg" ]; then
    printf 'reg_conf=1:'
    printf '%s\n' "$reg" | base64 -w 0 2>/dev/null || printf '%s\n' "$reg" | base64 | tr -d '\n'
    printf '\n'
  else
    printf 'reg_conf=0:\n'
  fi
else
  printf 'reg_conf=0:\n'
fi
`,
      [smbConfPath, ksmbdConfPath]
    );
    if (r.code !== 0) {
      throw new Error(`Lecture des configurations impossible : ${r.err.trim()}`);
    }

    const kv: Record<string, string> = {};
    for (const line of r.out.split("\n")) {
      const i = line.indexOf("=");
      if (i > 0) kv[line.slice(0, i)] = line.slice(i + 1);
    }

    const decodeB64 = (v?: string): string | null => {
      if (!v || !v.startsWith("1:")) return null;
      const b64 = v.slice(2).trim();
      if (!b64) return "";
      const bin = atob(b64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    };

    const rawActive = kv.active as SmbConfigBackupBundle["activeBackend"];
    const bundle: SmbConfigBackupBundle = {
      schemaVersion: BACKUP_SCHEMA_VERSION,
      id,
      name,
      reason,
      createdAt: now.toISOString(),
      hostname: kv.hostname || "",
      activeBackend: VALID_BACKENDS.has(rawActive) ? rawActive : "none",
      smbConfPath,
      ksmbdConfPath,
      samba: {
        smbConf: decodeB64(kv.smb_conf),
        registryConf: decodeB64(kv.reg_conf),
      },
      ksmbd: {
        ksmbdConf: decodeB64(kv.ksmbd_conf),
      },
    };

    await this.writeBundleAtomic(bundle);
    return bundle;
  }

  /** Liste tous les backups locaux stockés dans /var/lib/cockpit-file-sharing/backups/. */
  async listBackups(): Promise<SmbConfigBackupSummary[]> {
    const r = await this.run(
      String.raw`
if [ ! -d "$1" ]; then exit 0; fi
python3 - "$1" <<'PY'
import json, os, sys
d = sys.argv[1]
out = []
for fn in sorted(os.listdir(d), reverse=True):
    if not fn.endswith(".json"):
        continue
    p = os.path.join(d, fn)
    if not os.path.isfile(p):
        continue
    try:
        st = os.stat(p)
        if st.st_size > 2 * 1024 * 1024:
            continue
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        if data.get("schemaVersion") != 1:
            continue
        samba = data.get("samba") or {}
        ksmbd = data.get("ksmbd") or {}
        out.append({
            "id": fn[:-5],
            "name": str(data.get("name") or fn[:-5]),
            "reason": str(data.get("reason") or "manual"),
            "createdAt": str(data.get("createdAt") or ""),
            "hostname": str(data.get("hostname") or ""),
            "activeBackend": str(data.get("activeBackend") or "none"),
            "hasSambaConf": bool((samba.get("smbConf") or "").strip()),
            "hasSambaRegistry": bool((samba.get("registryConf") or "").strip()),
            "hasKsmbdConf": bool((ksmbd.get("ksmbdConf") or "").strip()),
            "sizeBytes": int(st.st_size),
        })
    except Exception:
        continue
out.sort(key=lambda x: x.get("createdAt", ""), reverse=True)
print(json.dumps(out))
PY
`,
      [this.backupsDir]
    );
    if (r.code !== 0) {
      throw new Error(`Lecture de la liste des backups impossible : ${r.err.trim()}`);
    }
    const trimmed = r.out.trim();
    if (!trimmed) return [];
    const arr = JSON.parse(trimmed);
    return Array.isArray(arr) ? arr : [];
  }

  /** Lit et valide un backup local par son identifiant. */
  async readBackup(id: string): Promise<SmbConfigBackupBundle> {
    const path = this.backupPathFor(id);
    const content = await unwrap(new File(this.server, path).read({ superuser: "try" }));
    const parsed = parseBackupBundleJson(content);
    return { ...parsed, id };
  }

  /** Valide un JSON téléversé par l'utilisateur et l'enregistre dans le stockage local du NAS. */
  async uploadBackup(rawJson: string, customName?: string): Promise<SmbConfigBackupBundle> {
    const bundle = prepareUploadedBundle(rawJson, customName);
    await this.writeBundleAtomic(bundle);
    return bundle;
  }

  /** Supprime un backup local du NAS. */
  async deleteBackup(id: string): Promise<void> {
    const path = this.backupPathFor(id);
    const r = await this.run('rm -f -- "$1"', [path]);
    if (r.code !== 0) {
      throw new Error(`Suppression du backup impossible : ${r.err.trim()}`);
    }
  }

  /**
   * Restaure un backup local sur le NAS :
   *  1. Refuse les directives qui exécutent des commandes (root preexec, *script…) sauf accord explicite.
   *  2. Crée automatiquement un backup de sécurité avant toute écriture (si activé).
   *  3. Valide smb.conf ET le registre avec testparm avant d'écrire.
   *  4. Applique Samba (smb.conf + registre net conf) et/ou ksmbd.conf.
   *  5. Recharge le moteur actif ou bascule vers le moteur du backup (arrêt vérifié, port 445 libre).
   *  6. En cas d'échec après une écriture : retour automatique au backup de sécurité.
   */
  async restoreBackup(id: string, opts: RestoreBackupOptions): Promise<RestoreOutcome> {
    const steps: string[] = [];
    const warnings: string[] = [];
    const bundle = await this.readBackup(id);
    // Les chemins écrits viennent de la configuration de CETTE machine, jamais du JSON : un backup
    // téléversé pourrait sinon désigner n'importe quel fichier (/etc/sudoers…) et le faire écraser en root.
    const smbConfPath = opts.smbConfPath || "/etc/samba/smb.conf";
    const ksmbdConfPath = opts.ksmbdConfPath || KSMBD_CONF;
    if (opts.restoreSamba && bundle.smbConfPath !== smbConfPath) {
      warnings.push(`Le backup a été pris depuis ${bundle.smbConfPath} : il est restauré dans ${smbConfPath}.`);
    }
    if (opts.restoreKsmbd && bundle.ksmbdConfPath !== ksmbdConfPath) {
      warnings.push(`Le backup a été pris depuis ${bundle.ksmbdConfPath} : il est restauré dans ${ksmbdConfPath}.`);
    }

    if (!opts.restoreSamba && !opts.restoreKsmbd) {
      return {
        ok: false,
        backupId: id,
        rolledBack: false,
        steps,
        warnings,
        error: "Sélectionnez au moins Samba ou ksmbd à restaurer.",
      };
    }

    // 1. Directives dangereuses : refus AVANT toute écriture, avec la liste complète
    if (opts.restoreSamba && !opts.allowDangerousDirectives) {
      const danger = [
        ...findDangerousDirectives(bundle.samba.smbConf),
        ...findDangerousDirectives(bundle.samba.registryConf),
      ];
      if (danger.length) {
        return {
          ok: false,
          backupId: id,
          rolledBack: false,
          steps,
          warnings,
          dangerousDirectives: danger,
          error:
            "Ce backup contient des directives Samba qui exécutent des commandes en root. " +
            "Restauration refusée tant qu'elles ne sont pas confirmées une par une :\n" +
            describeDangerous(danger),
        };
      }
    }

    // ksmbd-tools rejette tout le fichier sur une seule ligne invalide (ksmbd ne redémarrerait plus) :
    // refus avant toute écriture, comme testparm pour Samba
    if (opts.restoreKsmbd && bundle.ksmbd.ksmbdConf !== null) {
      const errors = parseIni(bundle.ksmbd.ksmbdConf, "ksmbd").errors ?? [];
      if (errors.length) {
        return {
          ok: false,
          backupId: id,
          rolledBack: false,
          steps,
          warnings,
          error:
            "ksmbd.conf du backup rejeté (ksmbd-tools refuserait le fichier) :\n" +
            errors.map((e) => `ligne ${e.line} : ${e.text} — ${e.reason}`).join("\n"),
        };
      }
    }

    let preRestoreBackupId: string | undefined;
    if (opts.autoBackupBeforeRestore !== false) {
      try {
        const pre = await this.createBackup({
          name: `avant-restauration-${bundle.name}`,
          reason: "auto-before-restore",
          smbConfPath,
          ksmbdConfPath,
        });
        preRestoreBackupId = pre.id;
        steps.push(`Sauvegarde automatique préalable créée : ${pre.id}`);
      } catch (e: any) {
        return {
          ok: false,
          backupId: id,
          rolledBack: false,
          steps,
          warnings,
          error: `Sauvegarde préalable impossible : ${e?.message ?? String(e)}`,
        };
      }
    }

    let written = false;
    /** Échec : si quelque chose a déjà été écrit, revient automatiquement au backup de sécurité. */
    const failure = async (error: string): Promise<RestoreOutcome> => {
      let rolledBack = false;
      if (written && preRestoreBackupId) {
        try {
          const back = await this.restoreBackup(preRestoreBackupId, {
            restoreSamba: opts.restoreSamba,
            restoreKsmbd: opts.restoreKsmbd,
            switchToBackupBackend: false,
            persistAtBoot: false,
            autoBackupBeforeRestore: false,
            allowDangerousDirectives: true, // état précédent de CETTE machine
            smbConfPath,
            ksmbdConfPath,
          });
          rolledBack = back.ok;
          if (back.ok) steps.push(`Retour automatique au backup de sécurité ${preRestoreBackupId} effectué.`);
          else warnings.push(`Retour automatique au backup ${preRestoreBackupId} échoué : ${back.error}`);
        } catch (e: any) {
          warnings.push(`Retour automatique au backup ${preRestoreBackupId} échoué : ${e?.message ?? String(e)}`);
        }
      } else if (written) {
        warnings.push("Aucun backup de sécurité n'a été pris : la configuration peut être à moitié restaurée.");
      }
      return { ok: false, backupId: id, preRestoreBackupId, rolledBack, steps, warnings, error };
    };

    let workDir: string | undefined;
    try {
      workDir = await this.makeWorkDir();

      // -------------------------------------------------------------- Restauration Samba
      if (opts.restoreSamba) {
        const hasSamba = bundle.samba.smbConf !== null || bundle.samba.registryConf !== null;
        if (!hasSamba) {
          warnings.push("Ce backup ne contient aucune configuration Samba : section Samba ignorée.");
        } else {
          const tmpReg = `${workDir}/registre.conf`;
          const tmpSmb = `${workDir}/smb.conf`;
          const hasReg = !!bundle.samba.registryConf && !!bundle.samba.registryConf.trim();

          // Validation testparm des DEUX fichiers avant toute écriture
          const tpScript =
            'export PATH="$PATH:/usr/sbin:/sbin"; command -v testparm >/dev/null || { echo "testparm introuvable" >&2; exit 1; }; testparm -s --suppress-prompt "$1" >/dev/null';
          if (hasReg) {
            await this.writeFile(tmpReg, bundle.samba.registryConf!);
            const tp = await this.run(tpScript, [tmpReg]);
            if (tp.code !== 0) {
              return failure(`Configuration Samba (registre) rejetée par testparm : ${tp.err.trim() || tp.out.trim()}`);
            }
          }
          if (bundle.samba.smbConf !== null) {
            await this.writeFile(tmpSmb, bundle.samba.smbConf);
            const tp = await this.run(tpScript, [tmpSmb]);
            if (tp.code !== 0) {
              return failure(`${smbConfPath} du backup rejeté par testparm : ${tp.err.trim() || tp.out.trim()}`);
            }
          }

          if (bundle.samba.smbConf !== null) {
            written = true;
            const mv = await this.run(
              'mkdir -p -- "$(dirname -- "$2")" && chmod 0644 -- "$1" && mv -f -- "$1" "$2"',
              [tmpSmb, smbConfPath]
            );
            if (mv.code !== 0) return failure(`Restauration de ${smbConfPath} échouée : ${mv.err.trim()}`);
            steps.push(`Fichier ${smbConfPath} restauré.`);
          }

          if (bundle.samba.registryConf !== null) {
            written = true;
            const imp = await this.run(
              String.raw`
set -e
export PATH="$PATH:/usr/sbin:/sbin"
if ! command -v net >/dev/null 2>&1; then
  exit 0
fi
if [ ! -f "$1" ] || ! grep -Eiq '^[[:space:]]*include[[:space:]]*=[[:space:]]*registry' "$1"; then
  if [ -n "$2" ] && [ -s "$2" ]; then
    printf '[global]\n\tinclude = registry\n' > "$1"
  fi
fi
net conf drop
if [ -n "$2" ] && [ -s "$2" ]; then
  net conf import "$2"
fi
`,
              [smbConfPath, hasReg ? tmpReg : ""]
            );
            if (imp.code !== 0) {
              return failure(`Restauration du registre Samba (net conf import) échouée : ${imp.err.trim() || imp.out.trim()}`);
            }
            steps.push("Registre Samba (net conf) restauré.");
          }
        }
      }

      // -------------------------------------------------------------- Restauration ksmbd
      if (opts.restoreKsmbd) {
        if (bundle.ksmbd.ksmbdConf === null) {
          warnings.push("Ce backup ne contient pas de ksmbd.conf : section ksmbd ignorée.");
        } else {
          const tmpK = `${workDir}/ksmbd.conf`;
          await this.writeFile(tmpK, bundle.ksmbd.ksmbdConf);
          written = true;
          const mv = await this.run(
            'mkdir -p -- "$(dirname -- "$2")" && chmod 0644 -- "$1" && mv -f -- "$1" "$2"',
            [tmpK, ksmbdConfPath]
          );
          if (mv.code !== 0) return failure(`Restauration de ${ksmbdConfPath} échouée : ${mv.err.trim()}`);
          steps.push(`Fichier ${ksmbdConfPath} restauré.`);
        }
      }
    } catch (e: any) {
      return failure(`Erreur inattendue pendant la restauration : ${e?.message ?? String(e)}`);
    } finally {
      await this.removeWorkDir(workDir);
    }

    // -------------------------------------------------------------- Bascule ou rechargement du moteur
    const targetBackend: SmbBackend | undefined =
      opts.switchToBackupBackend && (bundle.activeBackend === "samba" || bundle.activeBackend === "ksmbd")
        ? bundle.activeBackend
        : undefined;

    if (targetBackend) {
      const sw = await this.run(
        String.raw`
export PATH="$PATH:/usr/sbin:/sbin"
` + STOP_VERIFY_FN + String.raw`
target="$1"
persist="$2"
unit="smbd.service"
if systemctl list-unit-files smb.service 2>/dev/null | grep -q '^smb\.service'; then
  if ! systemctl list-unit-files smbd.service 2>/dev/null | grep -q '^smbd\.service'; then
    unit="smb.service"
  fi
fi
was_samba=0; systemctl is-active --quiet "$unit" 2>/dev/null && was_samba=1
was_nmbd=0; systemctl is-active --quiet nmbd.service 2>/dev/null && was_nmbd=1
was_ksmbd=0; systemctl is-active --quiet ksmbd.service 2>/dev/null && was_ksmbd=1

if [ "$target" = "samba" ]; then
  if [ "$was_ksmbd" = 1 ] && ! stop_verify ksmbd.service; then
    systemctl start ksmbd.service 2>/dev/null && echo "ROLLED_BACK=1"
    exit 1
  fi
  if ! systemctl restart "$unit"; then
    if [ "$was_ksmbd" = 1 ]; then
      systemctl start ksmbd.service 2>/dev/null && echo "ROLLED_BACK=1"
    fi
    exit 1
  fi
  if [ "$persist" = 1 ]; then
    if systemctl cat -- ksmbd.service >/dev/null 2>&1 && ! systemctl disable ksmbd.service; then echo "WARN=ksmbd.service n'a pas pu être désactivé au démarrage"; fi
    systemctl enable "$unit" || echo "WARN=$unit n'a pas pu être activé au démarrage"
  fi
  echo "STARTED=$unit"
else
  if [ "$was_samba" = 1 ]; then
    if ! stop_verify "$unit"; then
      systemctl start "$unit" 2>/dev/null && echo "ROLLED_BACK=1"
      [ "$was_nmbd" = 1 ] && systemctl start nmbd.service 2>/dev/null
      exit 1
    fi
    [ "$was_nmbd" = 1 ] && systemctl stop nmbd.service 2>/dev/null
  fi
  if ! systemctl restart ksmbd.service; then
    if [ "$was_samba" = 1 ]; then
      systemctl start "$unit" 2>/dev/null && echo "ROLLED_BACK=1"
      [ "$was_nmbd" = 1 ] && systemctl start nmbd.service 2>/dev/null
    fi
    exit 1
  fi
  if [ "$persist" = 1 ]; then
    if systemctl cat -- "$unit" >/dev/null 2>&1 && ! systemctl disable "$unit"; then echo "WARN=$unit n'a pas pu être désactivé au démarrage"; fi
    systemctl enable ksmbd.service || echo "WARN=ksmbd.service n'a pas pu être activé au démarrage"
  fi
  if systemctl is-enabled --quiet wsdd2.service 2>/dev/null; then
    systemctl restart wsdd2.service || echo "WARN=wsdd2.service n'a pas pu être relancé (découverte réseau Windows absente)"
  fi
  echo "STARTED=ksmbd.service"
fi
`,
        [targetBackend, opts.persistAtBoot ? "1" : "0"]
      );
      if (sw.code !== 0) {
        const rolledBack = sw.out.includes("ROLLED_BACK=1");
        if (rolledBack) steps.push("Rollback automatique du moteur SMB précédent effectué.");
        warnings.push(
          `La configuration du backup est appliquée mais le moteur ${targetBackend} n'a pas démarré. ` +
            (preRestoreBackupId ? `Pour revenir à l'état d'avant, restaurez ${preRestoreBackupId}.` : "")
        );
        return {
          ok: false,
          backupId: id,
          preRestoreBackupId,
          rolledBack,
          steps,
          warnings,
          error: `Échec du démarrage du moteur ${targetBackend} : ${sw.err.trim() || sw.out.trim()}`,
        };
      }
      for (const line of sw.out.split("\n")) if (line.startsWith("WARN=")) warnings.push(line.slice(5));
      steps.push(`Moteur SMB basculé/redémarré sur ${targetBackend}.`);
      return {
        ok: true,
        backupId: id,
        preRestoreBackupId,
        switchedTo: targetBackend,
        rolledBack: false,
        steps,
        warnings,
      };
    }

    // Sans changement de moteur : recharger/redémarrer le moteur actuellement actif
    const rel = await this.run(String.raw`
export PATH="$PATH:/usr/sbin:/sbin"
unit="smbd.service"
if systemctl list-unit-files smb.service 2>/dev/null | grep -q '^smb\.service'; then
  if ! systemctl list-unit-files smbd.service 2>/dev/null | grep -q '^smbd\.service'; then
    unit="smb.service"
  fi
fi
rc=0
if systemctl is-active --quiet "$unit" 2>/dev/null; then
  if systemctl reload-or-restart "$unit"; then echo "RELOADED=$unit"; else rc=1; fi
fi
if systemctl is-active --quiet ksmbd.service 2>/dev/null; then
  if systemctl restart ksmbd.service; then echo "RELOADED=ksmbd.service"; else rc=1; fi
fi
exit "$rc"
`);
    if (rel.code !== 0) {
      // le moteur actif refuse la configuration restaurée : retour au backup de sécurité (étape 6)
      return failure(`Rechargement du service actif après restauration échoué : ${rel.err.trim() || rel.out.trim() || "code " + rel.code}`);
    } else if (rel.out.trim()) {
      steps.push(`Service rechargé : ${rel.out.trim().replace(/\n/g, ", ")}`);
    }

    return {
      ok: true,
      backupId: id,
      preRestoreBackupId,
      rolledBack: false,
      steps,
      warnings,
    };
  }
}
