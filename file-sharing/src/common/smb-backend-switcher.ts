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
    ksmbdInstalled: kv.ksmbd_inst === "1",
    ksmbdActive,
    ksmbdEnabled: kv.ksmbd_enabled === "1",
    ksmbdConfExists: kv.ksmbd_conf === "1",
    smbConfExists: kv.smb_conf === "1",
    port445Holder: kv.port445 || "",
    activeBackend,
    sambaUsers,
    ksmbdUsers,
    missingSambaUsers: ksmbdUsers.filter((u) => !sambaSet.has(u)),
    missingKsmbdUsers: sambaUsers.filter((u) => !ksmbdSet.has(u)),
    wsdd2BoundTo: kv.wsdd2_binds || "",
  };
}

export class SmbBackendSwitcher {
  constructor(private server: Server = defaultServer) {}

  private run(script: string, args: string[] = []): Promise<RunResult> {
    return unwrap(
      this.server
        .execute(new BashCommand(script, args, { superuser: "try" }), false)
        .map((p) => ({ code: p.exitStatus, out: p.getStdout(), err: p.getStderr() }))
    );
  }

  async probe(smbConfPath: string = "/etc/samba/smb.conf"): Promise<SmbBackendStatus> {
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
{ command -v ksmbd.mountd >/dev/null 2>&1 && modinfo ksmbd >/dev/null 2>&1; } && echo "ksmbd_inst=1" || echo "ksmbd_inst=0"
{ systemctl is-active -q ksmbd.service 2>/dev/null || pgrep -x ksmbd.mountd >/dev/null 2>&1; } && echo "ksmbd_active=1" || echo "ksmbd_active=0"
systemctl is-enabled -q ksmbd.service 2>/dev/null && echo "ksmbd_enabled=1" || echo "ksmbd_enabled=0"
[ -f "$1" ] && echo "ksmbd_conf=1" || echo "ksmbd_conf=0"
[ -f "$2" ] && echo "smb_conf=1" || echo "smb_conf=0"
p445=$(ss -tlnp 'sport = :445' 2>/dev/null | awk 'NR>1{print $NF}' | tr '\n' ' ')
echo "port445=$p445"
ws=$(systemctl show -p BindsTo --value wsdd2.service 2>/dev/null || true)
echo "wsdd2_binds=$ws"
echo "--samba-users"
command -v pdbedit >/dev/null 2>&1 && pdbedit -L 2>/dev/null || true
echo "--ksmbd-users"
[ -f "$3" ] && cat -- "$3" 2>/dev/null || true
`, [KSMBD_CONF, smbConfPath, KSMBD_PWDDB]);
    return parseBackendProbe(r.out);
  }

  /**
   * Bascule proprement entre Samba et ksmbd avec :
   *  - pré-contrôle d'installation ;
   *  - sauvegarde horodatée + import optionnel dans le registre Samba (`net conf import`) ;
   *  - arrêt du moteur actuel puis démarrage du moteur cible ;
   *  - rollback automatique si le moteur cible échoue à démarrer.
   */
  async switchTo(target: SmbBackend, opts: SwitchOptions): Promise<SwitchOutcome> {
    const smbConfPath = opts.smbConfPath || "/etc/samba/smb.conf";
    const status = await this.probe(smbConfPath);
    const steps: string[] = [];
    const warnings: string[] = [];
    let backupId: string | undefined;
    let backupPath: string | undefined;

    // Backup local automatique complet (Samba + ksmbd) avant toute bascule
    if (!opts.skipAutoBackup) {
      try {
        const backupMgr = new SmbConfigBackupManager(this.server);
        const fromLabel = status.activeBackend === "none" ? "inactif" : status.activeBackend;
        const bundle = await backupMgr.createBackup({
          name: `auto-avant-bascule-${fromLabel}-vers-${target}`,
          reason: "auto-before-switch",
          smbConfPath,
        });
        backupId = bundle.id;
        steps.push(`Backup automatique créé : ${bundle.id}`);
      } catch (e: any) {
        return {
          ok: false,
          target,
          rolledBack: false,
          steps,
          warnings,
          error: `Backup automatique avant bascule impossible : ${e?.message ?? String(e)}`,
        };
      }
    }

    if (target === "samba") {
      if (!status.sambaInstalled) {
        return {
          ok: false,
          target,
          rolledBack: false,
          steps,
          warnings,
          error: "Samba (smbd) n'est pas installé sur cette machine. Installez-le d'abord (apt install samba).",
        };
      }
      if (status.missingSambaUsers.length) {
        warnings.push(
          `Utilisateurs présents dans ksmbd mais absents de Samba : ${status.missingSambaUsers.join(", ")}. Créez leur mot de passe avec « smbpasswd -a ${status.missingSambaUsers[0]} » (ou via le bouton Mots de passe Samba).`
        );
      }

      // Import optionnel de la configuration convertie depuis ksmbd.conf dans le registre Samba
      if (opts.importConvertedConfig) {
        const stamp = new Date().toISOString().replace(/[:.]/g, "-");
        backupPath = `${smbConfPath}.bak-${stamp}`;
        const tmpConf = `/tmp/cockpit-file-sharing-samba-${stamp}.conf`;
        const bak = await this.run(
          'mkdir -p -- "$(dirname -- "$1")" && { [ ! -f "$1" ] || cp -a -- "$1" "$2"; }',
          [smbConfPath, backupPath]
        );
        if (bak.code !== 0) {
          return {
            ok: false,
            target,
            rolledBack: false,
            steps,
            warnings,
            error: `Sauvegarde de ${smbConfPath} impossible : ${bak.err.trim()}`,
          };
        }
        steps.push(`Sauvegarde créée : ${backupPath}`);

        const tmpFile = new File(this.server, tmpConf);
        await unwrap(tmpFile.create(true, { superuser: "try" }).andThen((f) => f.replace(opts.importConvertedConfig!, { superuser: "try" })));

        // Vérifie la syntaxe avec testparm avant de toucher au registre ou aux services
        const tp = await this.run('command -v testparm >/dev/null && testparm -s --suppress-prompt "$1" >/dev/null', [tmpConf]);
        if (tp.code !== 0) {
          await this.run('rm -f -- "$1"', [tmpConf]);
          return {
            ok: false,
            target,
            rolledBack: false,
            backupPath,
            steps,
            warnings,
            error: `La configuration Samba générée a été rejetée par testparm : ${tp.err.trim() || tp.out.trim()}`,
          };
        }

        // Assure include = registry dans smb.conf et importe dans net conf
        const imp = await this.run(
          String.raw`
set -e
if [ ! -f "$1" ] || ! grep -Eiq '^[[:space:]]*include[[:space:]]*=[[:space:]]*registry' "$1"; then
  printf '[global]\n\tinclude = registry\n' > "$1"
fi
net conf import "$2"
rm -f -- "$2"
`,
          [smbConfPath, tmpConf]
        );
        if (imp.code !== 0) {
          await this.run('rm -f -- "$1"', [tmpConf]);
          return {
            ok: false,
            target,
            rolledBack: false,
            backupPath,
            steps,
            warnings,
            error: `Échec de net conf import : ${imp.err.trim() || imp.out.trim()}`,
          };
        }
        steps.push("Configuration convertie importée dans le registre Samba (net conf import).");
      }

      // Arrêt ksmbd puis démarrage Samba (avec rollback automatique si Samba échoue)
      const wasKsmbdActive = status.ksmbdActive;
      if (wasKsmbdActive) {
        const stop = await this.run('systemctl stop ksmbd.service; command -v ksmbd.control >/dev/null && ksmbd.control --shutdown 2>/dev/null || true');
        if (stop.code !== 0) {
          warnings.push(`Arrêt ksmbd : ${stop.err.trim()}`);
        } else {
          steps.push("Service ksmbd.service arrêté.");
        }
      }

      const start = await this.run('systemctl start "$1"', [status.sambaService]);
      if (start.code !== 0) {
        let rolledBack = false;
        if (wasKsmbdActive) {
          const rb = await this.run("systemctl start ksmbd.service");
          rolledBack = rb.code === 0;
          if (rolledBack) steps.push("Rollback automatique : ksmbd.service redémarré.");
        }
        return {
          ok: false,
          target,
          rolledBack,
          backupPath,
          steps,
          warnings,
          error: `Échec du démarrage de ${status.sambaService} : ${start.err.trim() || start.out.trim()}`,
        };
      }
      steps.push(`Service ${status.sambaService} démarré sur le port 445.`);

      if (opts.persistAtBoot) {
        await this.run('systemctl disable ksmbd.service 2>/dev/null || true; systemctl enable "$1"', [status.sambaService]);
        steps.push(`Persistance au démarrage : ${status.sambaService} activé, ksmbd.service désactivé.`);
      }
      if (status.wsdd2BoundTo.includes("ksmbd.service")) {
        warnings.push("wsdd2.service est lié (BindsTo=) à ksmbd.service : il a été arrêté pendant le test Samba (repartira automatiquement au retour sur ksmbd).");
      }
      return { ok: true, target, rolledBack: false, backupId, backupPath, steps, warnings };
    }

    // -------------------------------------------------------------- target === "ksmbd"
    if (!status.ksmbdInstalled) {
      return {
        ok: false,
        target,
        rolledBack: false,
        steps,
        warnings,
        error: "ksmbd (module noyau ou ksmbd-tools) n'est pas installé sur cette machine.",
      };
    }
    if (!status.ksmbdConfExists) {
      return {
        ok: false,
        target,
        rolledBack: false,
        steps,
        warnings,
        error: `${KSMBD_CONF} est introuvable. Générez-le d'abord via l'onglet Conversion Samba → ksmbd.`,
      };
    }
    if (status.missingKsmbdUsers.length) {
      warnings.push(
        `Utilisateurs présents dans Samba mais absents de ksmbd : ${status.missingKsmbdUsers.join(", ")}. Ajoutez-les avec « ksmbd.adduser -a ${status.missingKsmbdUsers[0]} ».`
      );
    }

    const wasSambaActive = status.sambaActive;
    if (wasSambaActive) {
      await this.run('systemctl stop "$1"; systemctl stop nmbd.service 2>/dev/null || true', [status.sambaService]);
      steps.push(`Service ${status.sambaService} arrêté.`);
    }

    const start = await this.run("systemctl start ksmbd.service");
    if (start.code !== 0) {
      let rolledBack = false;
      if (wasSambaActive) {
        const rb = await this.run('systemctl start "$1"', [status.sambaService]);
        rolledBack = rb.code === 0;
        if (rolledBack) steps.push(`Rollback automatique : ${status.sambaService} redémarré.`);
      }
      return {
        ok: false,
        target,
        rolledBack,
        steps,
        warnings,
        error: `Échec du démarrage de ksmbd.service : ${start.err.trim() || start.out.trim()}`,
      };
    }
    steps.push("Service ksmbd.service démarré sur le port 445.");

    if (opts.persistAtBoot) {
      await this.run('systemctl disable "$1" 2>/dev/null || true; systemctl enable ksmbd.service', [status.sambaService]);
      steps.push(`Persistance au démarrage : ksmbd.service activé, ${status.sambaService} désactivé.`);
    }
    if (status.wsdd2BoundTo.includes("ksmbd.service")) {
      await this.run("systemctl restart wsdd2.service 2>/dev/null || true");
      steps.push("wsdd2.service relancé avec ksmbd.");
    }
    return { ok: true, target, rolledBack: false, backupId, steps, warnings };
  }
}
