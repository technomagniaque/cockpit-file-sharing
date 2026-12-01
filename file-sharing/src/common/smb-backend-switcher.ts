/**
 * Mécanisme de bascule sécurisée entre Samba (smbd) et ksmbd (noyau Linux) :
 *  - conversion ksmbd.conf → smb.conf / registre Samba (sens inverse de samba-to-ksmbd.ts),
 *    avec option d'activation de strict sync = no + AIO / io_uring pour test ZFS ;
 *  - sonde des services systemd, du port 445, des binaires installés, des utilisateurs
 *    (pdbedit vs ksmbdpwd.db) et de la dépendance wsdd2 ;
 *  - bascule atomique avec sauvegarde horodatée, validation testparm, et rollback
 *    automatique si le moteur cible ne démarre pas.
 */
import { BashCommand, File, server as defaultServer, unwrap, type Server } from "@45drives/houston-common-lib";
import { parseIni, serializeIni, type IniDocument, type IniSection } from "@/tabs/ksmbd/ini";
import { KSMBD_CONF, KSMBD_PWDDB, type RunResult } from "@/tabs/ksmbd/ksmbd-manager";
import { ksmbdBool, ksmbdOpt, normalizeKey } from "@/tabs/ksmbd/ksmbd-params";
import { SmbConfigBackupManager } from "./smb-config-backups";
import {
  describeDangerous,
  findDangerousDirectives,
  MAKE_WORKDIR_SCRIPT,
  REMOVE_WORKDIR_SCRIPT,
  STOP_AND_VERIFY_SCRIPT,
  WORK_ROOT,
  type DangerousDirective,
} from "./smb-safety";

export type SmbBackend = "samba" | "ksmbd";

export interface KsmbdToSambaOptions {
  /** Active strict sync = no, aio read/write size = 1, use sendfile = yes et vfs io_uring */
  enableAsyncStrictSyncNo: boolean;
  /** Conserve / ajoute les garde-fous de cohabitation NFSv4 (oplocks/leases/locks) */
  keepDualNfsSafe: boolean;
  /** Désactive NetBIOS/imprimantes pour un NAS SMB3 pur */
  nasPureSmb3: boolean;
}

export const defaultKsmbdToSambaOptions = (): KsmbdToSambaOptions => ({
  enableAsyncStrictSyncNo: true,
  keepDualNfsSafe: true,
  nasPureSmb3: true,
});

export interface ReverseReportLine {
  section: string;
  key?: string;
  from?: string;
  to?: string;
  action: "kept" | "converted" | "dropped" | "added" | "warning";
  note: string;
}

export interface KsmbdToSambaResult {
  doc: IniDocument;
  text: string;
  report: ReverseReportLine[];
  notes: string[];
}

const KSMBD_ONLY_GLOBAL = new Set([
  "smbdmaxiosize",
  "ipctimeout",
  "maxactivesessions",
  "maxsessionsperconnection",
  "maxipconnections",
  "kerberossupport",
  "kerberosservicename",
  "kerberoskeytabfile",
  "rootdirectory",
  "share:fakefscaps",
  "sharefakefscaps",
]);

const KSMBD_ONLY_SHARE = new Set([
  "crossmnt",
  "btrfsquotamap",
]);

function mapKsmbdOptToSambaEncrypt(v: string): string {
  const o = ksmbdOpt(v);
  if (o === "mandatory") return "required";
  if (o === "disabled") return "off";
  return "desired";
}

function mapKsmbdOptToSambaSigning(v: string): string {
  const o = ksmbdOpt(v);
  if (o === "mandatory") return "mandatory";
  if (o === "disabled") return "disabled";
  return "auto";
}

function setEntry(sec: IniSection, key: string, value: string) {
  const norm = normalizeKey(key);
  const existing = sec.entries.find((e) => normalizeKey(e.key) === norm);
  if (existing) existing.value = value;
  else sec.entries.push({ key, value });
}

function appendVfs(sec: IniSection, mod: string) {
  const existing = sec.entries.find((e) => normalizeKey(e.key) === "vfsobjects");
  const list = (existing?.value ?? "").split(/[\s,]+/).filter(Boolean);
  if (!list.includes(mod)) list.push(mod);
  setEntry(sec, "vfs objects", list.join(" "));
}

/**
 * Convertit un document ksmbd.conf en configuration Samba (smb.conf / net conf import).
 */
export function convertKsmbdToSamba(
  ksmbdText: string,
  opts: KsmbdToSambaOptions = defaultKsmbdToSambaOptions()
): KsmbdToSambaResult {
  const parsed = parseIni(ksmbdText, "ksmbd");
  const report: ReverseReportLine[] = [];
  const notes: string[] = [];
  const sections: IniSection[] = [];

  const globalOut: IniSection = { name: "global", entries: [], flavor: "samba" };
  sections.push(globalOut);

  for (const src of parsed.sections) {
    const isGlobal = src.name.toLowerCase() === "global";
    const out: IniSection = isGlobal ? globalOut : { name: src.name, entries: [], flavor: "samba" };
    if (!isGlobal) sections.push(out);

    for (const entry of src.entries) {
      const nk = normalizeKey(entry.key);
      const val = entry.value.trim();

      if (isGlobal && KSMBD_ONLY_GLOBAL.has(nk)) {
        report.push({
          section: src.name,
          key: entry.key,
          from: val,
          action: "dropped",
          note: "Option spécifique à ksmbd sans équivalent direct dans Samba.",
        });
        continue;
      }
      if (!isGlobal && KSMBD_ONLY_SHARE.has(nk)) {
        report.push({
          section: src.name,
          key: entry.key,
          from: val,
          action: "dropped",
          note: nk === "crossmnt"
            ? "Samba traverse déjà les sous-datasets ZFS nativement."
            : "Option spécifique à ksmbd ignorée par Samba.",
        });
        continue;
      }

      if (nk === "smb3encryption") {
        const targetKey = isGlobal ? "server smb encrypt" : "smb encrypt";
        const mapped = mapKsmbdOptToSambaEncrypt(val);
        setEntry(out, targetKey, mapped);
        report.push({
          section: src.name,
          key: entry.key,
          from: val,
          to: `${targetKey} = ${mapped}`,
          action: "converted",
          note: "Traduit au format chiffrement SMB3 de Samba.",
        });
        continue;
      }

      if (nk === "serversigning") {
        const mapped = mapKsmbdOptToSambaSigning(val);
        setEntry(out, "server signing", mapped);
        report.push({
          section: src.name,
          key: entry.key,
          from: val,
          to: `server signing = ${mapped}`,
          action: mapped === val.toLowerCase() ? "kept" : "converted",
          note: "Politique de signature Samba.",
        });
        continue;
      }

      if (nk === "tcpport") {
        setEntry(out, "smb ports", val);
        report.push({
          section: src.name,
          key: entry.key,
          from: val,
          to: `smb ports = ${val}`,
          action: "converted",
          note: "Renommé en smb ports pour Samba.",
        });
        continue;
      }

      if (nk === "aaplmodel") {
        setEntry(out, "fruit:model", val);
        report.push({
          section: src.name,
          key: entry.key,
          from: val,
          to: `fruit:model = ${val}`,
          action: "converted",
          note: "Traduit pour vfs_fruit (macOS).",
        });
        continue;
      }

      if (nk === "timemachine") {
        const enabled = ksmbdBool(val);
        setEntry(out, "fruit:time machine", enabled ? "yes" : "no");
        if (enabled) {
          appendVfs(out, "catia");
          appendVfs(out, "fruit");
          appendVfs(out, "streams_xattr");
        }
        report.push({
          section: src.name,
          key: entry.key,
          from: val,
          to: `fruit:time machine = ${enabled ? "yes" : "no"}`,
          action: "converted",
          note: "Traduit pour Time Machine via vfs_fruit.",
        });
        continue;
      }

      if (nk === "timemachinemaxsize") {
        setEntry(out, "fruit:time machine max size", val);
        report.push({
          section: src.name,
          key: entry.key,
          from: val,
          to: `fruit:time machine max size = ${val}`,
          action: "converted",
          note: "Quota Time Machine traduit pour vfs_fruit.",
        });
        continue;
      }

      if (nk === "maptoguest") {
        const mapped = val.toLowerCase() === "bad user" ? "Bad User" : "Never";
        setEntry(out, "map to guest", mapped);
        report.push({ section: src.name, key: entry.key, from: val, to: mapped, action: "kept", note: "Conservé." });
        continue;
      }

      // Clé standard conservée telle quelle
      setEntry(out, entry.key, val);
      report.push({ section: src.name, key: entry.key, from: val, to: val, action: "kept", note: "Compatible Samba." });
    }

    if (!isGlobal && opts.enableAsyncStrictSyncNo) {
      setEntry(out, "strict sync", "no");
      setEntry(out, "aio read size", "1");
      setEntry(out, "aio write size", "1");
      appendVfs(out, "io_uring");
      report.push({
        section: src.name,
        key: "strict sync",
        to: "no (+ aio + io_uring)",
        action: "added",
        note: "Mode asynchrone activé pour test de performances ZFS.",
      });
    }

    if (!isGlobal && opts.keepDualNfsSafe) {
      const hasNoOplocks = out.entries.some((e) => normalizeKey(e.key) === "oplocks" && !ksmbdBool(e.value));
      if (hasNoOplocks) {
        setEntry(out, "kernel oplocks", "no");
        setEntry(out, "kernel share modes", "no");
        setEntry(out, "posix locking", "no");
        report.push({
          section: src.name,
          key: "kernel share modes / posix locking",
          to: "no",
          action: "added",
          note: "Garde-fous cohabitation NFSv4 alignés sur oplocks = no.",
        });
      }
    }
  }

  // Options globales ajoutées selon choix
  if (opts.enableAsyncStrictSyncNo) {
    setEntry(globalOut, "strict sync", "no");
    setEntry(globalOut, "sync always", "no");
    setEntry(globalOut, "aio read size", "1");
    setEntry(globalOut, "aio write size", "1");
    setEntry(globalOut, "use sendfile", "yes");
    setEntry(globalOut, "smb2 max read", "8388608");
    setEntry(globalOut, "smb2 max write", "8388608");
    appendVfs(globalOut, "io_uring");
    report.push({
      section: "global",
      key: "strict sync",
      to: "no (+ aio read/write size = 1, use sendfile = yes, 8 Mo)",
      action: "added",
      note: "Profil asynchrone ZFS activé (test de performances ; attention aux ~5 s en vol en cas de crash brutal).",
    });
  }

  if (opts.nasPureSmb3) {
    if (!globalOut.entries.some((e) => normalizeKey(e.key) === "serverminprotocol")) {
      setEntry(globalOut, "server min protocol", "SMB2_10");
    }
    setEntry(globalOut, "disable netbios", "yes");
    setEntry(globalOut, "smb ports", "445");
    setEntry(globalOut, "load printers", "no");
    setEntry(globalOut, "disable spoolss", "yes");
    setEntry(globalOut, "printcap name", "/dev/null");
    report.push({
      section: "global",
      key: "SMB3 pur",
      to: "disable netbios = yes, smb ports = 445, impression coupée",
      action: "added",
      note: "Configuration NAS SMB3 propre sans NetBIOS ni CUPS.",
    });
  }

  if (opts.keepDualNfsSafe) {
    if (!globalOut.entries.some((e) => normalizeKey(e.key) === "smb2leases")) {
      setEntry(globalOut, "smb2 leases", "no");
    }
    if (!globalOut.entries.some((e) => normalizeKey(e.key) === "durablehandles")) {
      setEntry(globalOut, "durable handles", "no");
    }
  }

  notes.push(
    "Les bases de mots de passe sont distinctes : ksmbd lit /etc/ksmbd/ksmbdpwd.db et Samba lit tdbsam (smbpasswd -a <utilisateur>)."
  );

  const doc: IniDocument = { flavor: "samba", sections };
  const text = serializeIni(doc, [
    "Configuration Samba générée depuis ksmbd.conf par cockpit-file-sharing",
  ]);
  return { doc, text, report, notes };
}

// ------------------------------------------------------------------ Sonde & Bascule serveur

export interface SmbBackendStatus {
  sambaInstalled: boolean;
  sambaService: "smbd.service" | "smb.service";
  sambaActive: boolean;
  sambaEnabled: boolean;
  /** nmbd (NetBIOS) actif : à relancer si on revient sur Samba */
  nmbdActive: boolean;
  ksmbdInstalled: boolean;
  ksmbdActive: boolean;
  ksmbdEnabled: boolean;
  ksmbdConfExists: boolean;
  smbConfExists: boolean;
  port445Holder: string;
  activeBackend: SmbBackend | "both" | "none";
  sambaUsers: string[];
  ksmbdUsers: string[];
  missingSambaUsers: string[];
  missingKsmbdUsers: string[];
  /** pdbedit -L a échoué : sambaUsers est inconnu, pas vide (les écarts de comptes sont alors faux) */
  sambaUsersError?: string;
  /** ksmbdpwd.db présent mais illisible : ksmbdUsers est inconnu, pas vide */
  ksmbdUsersError?: string;
  wsdd2BoundTo: string;
}

export interface SwitchOptions {
  /** Persister l'activation au démarrage (enable cible / disable source) */
  persistAtBoot: boolean;
  /** Synchroniser / importer la configuration convertie avant démarrage de Samba */
  importConvertedConfig?: string;
  /** Chemin de smb.conf (ex. /etc/samba/smb.conf) */
  smbConfPath?: string;
  /** Désactive le backup automatique préalable dans /var/lib/cockpit-file-sharing/backups (défaut: false) */
  skipAutoBackup?: boolean;
  /**
   * Autorise l'import d'une configuration contenant des directives qui exécutent des commandes
   * (root preexec, *script, *command…). Par défaut : refusé, l'erreur les liste une par une.
   */
  allowDangerousDirectives?: boolean;
}

export interface SwitchOutcome {
  ok: boolean;
  target: SmbBackend;
  rolledBack: boolean;
  backupId?: string;
  backupPath?: string;
  steps: string[];
  warnings: string[];
  error?: string;
  /** Directives dangereuses trouvées (import refusé tant qu'elles ne sont pas confirmées) */
  dangerousDirectives?: DangerousDirective[];
}

/** Parse la sortie de `probeSmbBackends` (fonction pure, testable unitairement). */
export function parseBackendProbe(stdout: string): SmbBackendStatus {
  const kv: Record<string, string> = {};
  const sambaUsers: string[] = [];
  const ksmbdUsers: string[] = [];
  let section = "";
  for (const line of stdout.split("\n")) {
    if (line === "--samba-users") { section = "samba"; continue; }
    if (line === "--ksmbd-users") { section = "ksmbd"; continue; }
    if (section === "samba") {
      const u = line.split(":")[0]?.trim();
      if (u) sambaUsers.push(u);
      continue;
    }
    if (section === "ksmbd") {
      const u = line.split(":")[0]?.trim();
      if (u) ksmbdUsers.push(u);
      continue;
    }
    const i = line.indexOf("=");
    if (i > 0) kv[line.slice(0, i)] = line.slice(i + 1).trim();
  }

  const sambaActive = kv.samba_active === "1";
  const ksmbdActive = kv.ksmbd_active === "1";
  const activeBackend: SmbBackendStatus["activeBackend"] =
    sambaActive && ksmbdActive ? "both" : sambaActive ? "samba" : ksmbdActive ? "ksmbd" : "none";

  const sambaSet = new Set(sambaUsers);
  const ksmbdSet = new Set(ksmbdUsers);

  return {
    sambaInstalled: kv.samba_inst === "1",
    sambaService: kv.samba_unit === "smb.service" ? "smb.service" : "smbd.service",
    sambaActive,
    sambaEnabled: kv.samba_enabled === "1",
    nmbdActive: kv.nmbd_active === "1",
    ksmbdInstalled: kv.ksmbd_inst === "1",
    ksmbdActive,
    ksmbdEnabled: kv.ksmbd_enabled === "1",
    ksmbdConfExists: kv.ksmbd_conf === "1",
    smbConfExists: kv.smb_conf === "1",
    port445Holder: kv.port445 || "",
    activeBackend,
    sambaUsers,
    ksmbdUsers,
    // une liste illisible n'est pas vide : pas d'écart calculé à partir d'elle
    missingSambaUsers: kv.samba_users_error ? [] : ksmbdUsers.filter((u) => !sambaSet.has(u)),
    missingKsmbdUsers: kv.ksmbd_users_error ? [] : sambaUsers.filter((u) => !ksmbdSet.has(u)),
    ...(kv.samba_users_error ? { sambaUsersError: kv.samba_users_error } : {}),
    ...(kv.ksmbd_users_error ? { ksmbdUsersError: kv.ksmbd_users_error } : {}),
    wsdd2BoundTo: kv.wsdd2_binds || "",
  };
}

interface SwitchContext {
  steps: string[];
  warnings: string[];
  backupId?: string;
  backupPath?: string;
}

export class SmbBackendSwitcher {
  constructor(private server: Server = defaultServer) {}

  /** Exécute un script bash en root (surchargé dans les tests). */
  protected run(script: string, args: string[] = []): Promise<RunResult> {
    return unwrap(
      this.server
        .execute(new BashCommand(script, args, { superuser: "try" }), false)
        .map((p) => ({ code: p.exitStatus, out: p.getStdout(), err: p.getStderr() }))
    );
  }

  /** Écrit un fichier en root (surchargé dans les tests). */
  protected async writeFile(path: string, content: string): Promise<void> {
    await unwrap(
      new File(this.server, path)
        .create(true, { superuser: "try" })
        .andThen((f) => f.replace(content, { superuser: "try" }))
    );
  }

  /** Fabrique de gestionnaire de backups (surchargée dans les tests). */
  protected backupManager(): SmbConfigBackupManager {
    return new SmbConfigBackupManager(this.server);
  }

  async probe(smbConfPath: string = "/etc/samba/smb.conf"): Promise<SmbBackendStatus> {
    // Seuls les NOMS des utilisateurs ksmbd quittent le NAS (cut -f1) : ksmbdpwd.db contient
    // aussi les empreintes NT des mots de passe, qui ne doivent jamais aller au navigateur.
    const r = await this.run(String.raw`
export PATH="$PATH:/usr/sbin:/sbin"
unit="smbd.service"
if ! systemctl list-unit-files smbd.service 2>/dev/null | grep -q smbd.service && systemctl list-unit-files smb.service 2>/dev/null | grep -q smb.service; then
  unit="smb.service"
fi
echo "samba_unit=$unit"
command -v smbd >/dev/null 2>&1 && echo "samba_inst=1" || echo "samba_inst=0"
systemctl is-active -q "$unit" 2>/dev/null && echo "samba_active=1" || echo "samba_active=0"
systemctl is-enabled -q "$unit" 2>/dev/null && echo "samba_enabled=1" || echo "samba_enabled=0"
systemctl is-active -q nmbd.service 2>/dev/null && echo "nmbd_active=1" || echo "nmbd_active=0"
{ command -v ksmbd.mountd >/dev/null 2>&1 && modinfo ksmbd >/dev/null 2>&1; } && echo "ksmbd_inst=1" || echo "ksmbd_inst=0"
{ systemctl is-active -q ksmbd.service 2>/dev/null || pgrep -x ksmbd.mountd >/dev/null 2>&1; } && echo "ksmbd_active=1" || echo "ksmbd_active=0"
systemctl is-enabled -q ksmbd.service 2>/dev/null && echo "ksmbd_enabled=1" || echo "ksmbd_enabled=0"
[ -f "$1" ] && echo "ksmbd_conf=1" || echo "ksmbd_conf=0"
[ -f "$2" ] && echo "smb_conf=1" || echo "smb_conf=0"
p445=$(ss -tlnp 'sport = :445' 2>/dev/null | awk 'NR>1{print $NF}' | tr '\n' ' ')
echo "port445=$p445"
ws=$(systemctl show -p BindsTo --value wsdd2.service 2>/dev/null || true)
echo "wsdd2_binds=$ws"
su=""
if command -v pdbedit >/dev/null 2>&1 && ! su=$(pdbedit -L 2>/dev/null); then
  echo "samba_users_error=pdbedit -L : $(pdbedit -L 2>&1 >/dev/null | head -1)"; su=""
fi
ku=""
if [ -e "$3" ] && ! ku=$(cut -d: -f1 -- "$3" 2>/dev/null); then
  echo "ksmbd_users_error=$3 illisible : $(cut -d: -f1 -- "$3" 2>&1 >/dev/null | head -1)"; ku=""
fi
echo "--samba-users"
[ -z "$su" ] || printf '%s\n' "$su" | cut -d: -f1
echo "--ksmbd-users"
[ -z "$ku" ] || printf '%s\n' "$ku"
`, [KSMBD_CONF, smbConfPath, KSMBD_PWDDB]);
    return parseBackendProbe(r.out);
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

  /**
   * Remet smb.conf et le registre Samba dans l'état d'avant l'import.
   *   $1 smb.conf  $2 copie de smb.conf (absente si smb.conf n'existait pas)
   *   $3 export du registre d'avant (vide si le registre était vide)  $4 horodatage
   * Si smb.conf n'existait pas, celui créé par l'import est mis de côté (jamais supprimé).
   */
  private async restoreSambaConfig(
    smbConfPath: string,
    backupPath: string,
    regBefore: string,
    stamp: string
  ): Promise<RunResult> {
    return this.run(
      String.raw`
export PATH="$PATH:/usr/sbin:/sbin"
rc=0
if [ -f "$2" ]; then
  cp -a -- "$2" "$1" || rc=1
elif [ -f "$1" ]; then
  mv -- "$1" "$1.cree-par-import-annule-$4" || rc=1
fi
if command -v net >/dev/null 2>&1; then
  net conf drop || rc=1
  if [ -s "$3" ]; then net conf import "$3" || rc=1; fi
fi
exit "$rc"
`,
      [smbConfPath, backupPath, regBefore, stamp]
    );
  }

  /**
   * Bascule proprement entre Samba et ksmbd avec :
   *  - pré-contrôle d'installation et refus des directives qui exécutent des commandes ;
   *  - sauvegarde horodatée de smb.conf ET du registre, puis import (`net conf import`) ;
   *  - arrêt vérifié du moteur actuel (service arrêté ET port 445 libre) ;
   *  - démarrage du moteur cible ;
   *  - retour arrière complet si une étape échoue : smb.conf, registre, moteur d'origine
   *    (et nmbd s'il tournait).
   */
  async switchTo(target: SmbBackend, opts: SwitchOptions): Promise<SwitchOutcome> {
    const smbConfPath = opts.smbConfPath || "/etc/samba/smb.conf";
    const status = await this.probe(smbConfPath);
    const steps: string[] = [];
    const warnings: string[] = [];
    const ctx: SwitchContext = { steps, warnings };

    const fail = (error: string, rolledBack = false): SwitchOutcome => ({
      ok: false,
      target,
      rolledBack,
      backupId: ctx.backupId,
      backupPath: ctx.backupPath,
      steps,
      warnings,
      error,
    });

    // Refus des directives dangereuses AVANT toute écriture
    if (target === "samba" && opts.importConvertedConfig && !opts.allowDangerousDirectives) {
      const danger = findDangerousDirectives(opts.importConvertedConfig);
      if (danger.length) {
        return {
          ...fail(
            "La configuration à importer contient des directives qui exécutent des commandes en root. " +
              "Import refusé ; confirmez-les explicitement pour continuer :\n" +
              describeDangerous(danger)
          ),
          dangerousDirectives: danger,
        };
      }
    }

    // Backup local automatique complet (Samba + ksmbd) avant toute bascule
    if (!opts.skipAutoBackup) {
      try {
        const fromLabel = status.activeBackend === "none" ? "inactif" : status.activeBackend;
        const bundle = await this.backupManager().createBackup({
          name: `auto-avant-bascule-${fromLabel}-vers-${target}`,
          reason: "auto-before-switch",
          smbConfPath,
        });
        ctx.backupId = bundle.id;
        steps.push(`Backup automatique créé : ${bundle.id}`);
      } catch (e: any) {
        return fail(`Backup automatique avant bascule impossible : ${e?.message ?? String(e)}`);
      }
    }

    if (target === "samba") return this.switchToSamba(status, opts, smbConfPath, ctx, fail);
    return this.switchToKsmbd(status, opts, ctx, fail);
  }

  private async switchToSamba(
    status: SmbBackendStatus,
    opts: SwitchOptions,
    smbConfPath: string,
    ctx: SwitchContext,
    fail: (error: string, rolledBack?: boolean) => SwitchOutcome
  ): Promise<SwitchOutcome> {
    const { steps, warnings } = ctx;
    if (!status.sambaInstalled) {
      return fail("Samba (smbd) n'est pas installé sur cette machine. Installez-le d'abord (apt install samba).");
    }
    if (status.missingSambaUsers.length) {
      warnings.push(
        `Utilisateurs présents dans ksmbd mais absents de Samba : ${status.missingSambaUsers.join(", ")}. Créez leur mot de passe avec « smbpasswd -a ${status.missingSambaUsers[0]} » (ou via le bouton Mots de passe Samba).`
      );
    }
    for (const e of [status.sambaUsersError, status.ksmbdUsersError]) {
      if (e) warnings.push(`Comptes non comparés (${e}) : vérifiez à la main que chaque compte a un mot de passe Samba.`);
    }

    let workDir: string | undefined;
    let configChanged = false;
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    const backupPath = `${smbConfPath}.bak-${stamp}`;
    let regBefore = "";

    const undoConfig = async (): Promise<boolean> => {
      if (!configChanged) return true;
      const r = await this.restoreSambaConfig(smbConfPath, backupPath, regBefore, stamp);
      if (r.code === 0) {
        steps.push(`Retour arrière : ${smbConfPath} et registre Samba remis dans leur état d'avant l'import.`);
        return true;
      }
      warnings.push(
        `Retour arrière de la configuration INCOMPLET : ${r.err.trim()}. Restaurez le backup ${ctx.backupId ?? backupPath} depuis la carte Backups.`
      );
      return false;
    };

    try {
      // Import optionnel de la configuration convertie depuis ksmbd.conf dans le registre Samba
      if (opts.importConvertedConfig) {
        workDir = await this.makeWorkDir();
        regBefore = `${workDir}/registre-avant.conf`;
        const importFile = `${workDir}/import.conf`;

        const bak = await this.run(
          String.raw`
export PATH="$PATH:/usr/sbin:/sbin"
set -e
mkdir -p -- "$(dirname -- "$1")"
if [ -f "$1" ]; then cp -a -- "$1" "$2"; fi
: > "$3"
if command -v net >/dev/null 2>&1; then net conf list > "$3"; fi
`,
          [smbConfPath, backupPath, regBefore]
        );
        if (bak.code !== 0) {
          return fail(`Sauvegarde de ${smbConfPath} ou du registre impossible : ${bak.err.trim()}`);
        }
        ctx.backupPath = backupPath;
        steps.push(`Sauvegarde créée : ${backupPath} (et export du registre Samba).`);

        await this.writeFile(importFile, opts.importConvertedConfig);

        // Vérifie la syntaxe avec testparm avant de toucher au registre ou aux services
        const tp = await this.run(
          'export PATH="$PATH:/usr/sbin:/sbin"; command -v testparm >/dev/null || { echo "testparm introuvable" >&2; exit 1; }; testparm -s --suppress-prompt "$1" >/dev/null',
          [importFile]
        );
        if (tp.code !== 0) {
          return fail(`La configuration Samba générée a été rejetée par testparm : ${tp.err.trim() || tp.out.trim()}`);
        }

        // À partir d'ici, smb.conf et le registre changent : tout échec déclenche undoConfig().
        configChanged = true;
        const imp = await this.run(
          String.raw`
export PATH="$PATH:/usr/sbin:/sbin"
set -e
if [ ! -f "$1" ] || ! grep -Eiq '^[[:space:]]*include[[:space:]]*=[[:space:]]*registry' "$1"; then
  printf '[global]\n\tinclude = registry\n' > "$1"
  echo "SMBCONF_REPLACED=1"
fi
net conf import "$2"
`,
          [smbConfPath, importFile]
        );
        if (imp.code !== 0) {
          const undone = await undoConfig();
          return fail(`Échec de net conf import : ${imp.err.trim() || imp.out.trim()}`, undone);
        }
        if (imp.out.includes("SMBCONF_REPLACED=1")) {
          warnings.push(
            `${smbConfPath} ne contenait pas « include = registry » : il a été remplacé par une configuration qui lit le registre. L'ancien fichier est conservé dans ${backupPath}.`
          );
        }
        steps.push("Configuration convertie importée dans le registre Samba (net conf import).");
      }

      // Arrêt vérifié de ksmbd (service arrêté ET port 445 libre) avant de démarrer Samba
      const wasKsmbdActive = status.ksmbdActive;
      if (wasKsmbdActive) {
        const stop = await this.run(STOP_AND_VERIFY_SCRIPT, ["ksmbd.service"]);
        if (stop.code !== 0) {
          const undone = await undoConfig();
          const rb = await this.run("systemctl start ksmbd.service");
          if (rb.code === 0) steps.push("ksmbd.service maintenu ou relancé.");
          return fail(`Arrêt de ksmbd impossible, Samba n'a pas été démarré : ${stop.err.trim()}`, undone && rb.code === 0);
        }
        steps.push("Service ksmbd.service arrêté (port 445 libre).");
      }

      const start = await this.run('systemctl start "$1"', [status.sambaService]);
      if (start.code !== 0) {
        const undone = await undoConfig();
        let restarted = !wasKsmbdActive;
        if (wasKsmbdActive) {
          const rb = await this.run("systemctl start ksmbd.service");
          restarted = rb.code === 0;
          if (restarted) steps.push("Retour arrière : ksmbd.service redémarré.");
          else warnings.push(`ksmbd.service n'a pas pu être relancé : ${rb.err.trim()}`);
        }
        return fail(
          `Échec du démarrage de ${status.sambaService} : ${start.err.trim() || start.out.trim()}`,
          undone && restarted
        );
      }
      steps.push(`Service ${status.sambaService} démarré sur le port 445.`);

      if (opts.persistAtBoot) {
        await this.persistAtBoot(status.sambaService, "ksmbd.service", steps, warnings);
      }
      if (status.wsdd2BoundTo.includes("ksmbd.service")) {
        warnings.push("wsdd2.service est lié (BindsTo=) à ksmbd.service : il a été arrêté pendant le test Samba (repartira automatiquement au retour sur ksmbd).");
      }
      return { ok: true, target: "samba", rolledBack: false, backupId: ctx.backupId, backupPath: ctx.backupPath, steps, warnings };
    } catch (e: any) {
      const undone = await undoConfig();
      return fail(`Erreur inattendue pendant la bascule : ${e?.message ?? String(e)}`, undone && configChanged);
    } finally {
      await this.removeWorkDir(workDir);
    }
  }

  /**
   * Active `enable` au démarrage et désactive `disable`. Le service est déjà démarré :
   * un échec ici n'annule pas la bascule, mais il est signalé (au prochain redémarrage
   * du NAS, ce serait l'autre moteur SMB, ou aucun, qui démarrerait).
   */
  private async persistAtBoot(enable: string, disable: string, steps: string[], warnings: string[]): Promise<void> {
    // unité absente (moteur non installé) : rien à désactiver
    const dis = await this.run('systemctl cat -- "$1" >/dev/null 2>&1 || exit 0; systemctl disable -- "$1"', [disable]);
    const en = await this.run('systemctl enable -- "$1"', [enable]);
    if (en.code === 0 && dis.code === 0) {
      steps.push(`Persistance au démarrage : ${enable} activé, ${disable} désactivé.`);
      return;
    }
    if (en.code !== 0) warnings.push(`${enable} n'a pas pu être activé au démarrage : ${en.err.trim() || "code " + en.code}`);
    if (dis.code !== 0) warnings.push(`${disable} n'a pas pu être désactivé au démarrage : ${dis.err.trim() || "code " + dis.code}`);
  }

  private async switchToKsmbd(
    status: SmbBackendStatus,
    opts: SwitchOptions,
    ctx: SwitchContext,
    fail: (error: string, rolledBack?: boolean) => SwitchOutcome
  ): Promise<SwitchOutcome> {
    const { steps, warnings } = ctx;
    if (!status.ksmbdInstalled) {
      return fail("ksmbd (module noyau ou ksmbd-tools) n'est pas installé sur cette machine.");
    }
    if (!status.ksmbdConfExists) {
      return fail(`${KSMBD_CONF} est introuvable. Générez-le d'abord via l'onglet Conversion Samba → ksmbd.`);
    }
    if (status.missingKsmbdUsers.length) {
      warnings.push(
        `Utilisateurs présents dans Samba mais absents de ksmbd : ${status.missingKsmbdUsers.join(", ")}. Ajoutez-les avec « ksmbd.adduser -a ${status.missingKsmbdUsers[0]} ».`
      );
    }
    for (const e of [status.sambaUsersError, status.ksmbdUsersError]) {
      if (e) warnings.push(`Comptes non comparés (${e}) : vérifiez à la main que chaque compte a un mot de passe ksmbd (ksmbd.adduser).`);
    }

    const wasSambaActive = status.sambaActive;
    const wasNmbdActive = status.nmbdActive;

    const restartSamba = async (): Promise<boolean> => {
      if (!wasSambaActive) return true;
      const rb = await this.run('systemctl start "$1"', [status.sambaService]);
      if (rb.code !== 0) {
        warnings.push(`${status.sambaService} n'a pas pu être relancé : ${rb.err.trim()}`);
        return false;
      }
      steps.push(`Retour arrière : ${status.sambaService} redémarré.`);
      if (wasNmbdActive) {
        const nb = await this.run("systemctl start nmbd.service");
        if (nb.code === 0) steps.push("Retour arrière : nmbd.service redémarré.");
        else warnings.push(`nmbd.service n'a pas pu être relancé : ${nb.err.trim()}`);
      }
      return true;
    };

    if (wasSambaActive) {
      const stop = await this.run(STOP_AND_VERIFY_SCRIPT, [status.sambaService]);
      if (stop.code !== 0) {
        const rb = await restartSamba();
        return fail(`Arrêt de ${status.sambaService} impossible, ksmbd n'a pas été démarré : ${stop.err.trim()}`, rb);
      }
      steps.push(`Service ${status.sambaService} arrêté (port 445 libre).`);
      if (wasNmbdActive) {
        const nb = await this.run("systemctl stop nmbd.service");
        if (nb.code === 0) steps.push("Service nmbd.service arrêté (NetBIOS).");
        else warnings.push(`nmbd.service n'a pas pu être arrêté : ${nb.err.trim() || "code " + nb.code}`);
      }
    }

    const start = await this.run("systemctl start ksmbd.service");
    if (start.code !== 0) {
      const rb = await restartSamba();
      return fail(`Échec du démarrage de ksmbd.service : ${start.err.trim() || start.out.trim()}`, wasSambaActive && rb);
    }
    steps.push("Service ksmbd.service démarré sur le port 445.");

    if (opts.persistAtBoot) {
      await this.persistAtBoot("ksmbd.service", status.sambaService, steps, warnings);
    }
    if (status.wsdd2BoundTo.includes("ksmbd.service")) {
      const w = await this.run("systemctl restart wsdd2.service");
      if (w.code === 0) steps.push("wsdd2.service relancé avec ksmbd.");
      else warnings.push(`wsdd2.service n'a pas pu être relancé (découverte réseau Windows absente) : ${w.err.trim() || "code " + w.code}`);
    }
    return { ok: true, target: "ksmbd", rolledBack: false, backupId: ctx.backupId, steps, warnings };
  }
}
