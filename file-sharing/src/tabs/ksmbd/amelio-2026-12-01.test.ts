/**
 * Tests de la reprise du 2026-12-01 (Claude) : lecture exacte de ksmbd-tools,
 * contrôles avant écriture, conversion, restauration de sauvegarde, sonde du commutateur.
 */
import { describe, it, expect } from "vitest";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseIni, getValue, findSection, ksmbdWriteIssues, type IniDocument } from "./ini";
import { convertSambaToKsmbd, defaultConversionOptions } from "./samba-to-ksmbd";
import { KSMBD_CONF, type RunResult } from "./ksmbd-manager";
import { SmbConfigBackupManager, BACKUP_SCHEMA_VERSION, type SmbConfigBackupBundle, type CreateBackupOptions } from "@/common/smb-config-backups";
import { SmbBackendSwitcher, parseBackendProbe } from "@/common/smb-backend-switcher";

const K = (t: string) => parseIni(t, "ksmbd");

describe("parseIni « ksmbd » : lecture exacte de tools/config_parser.c", () => {
  it("fichier CRLF : chaque ligne est rejetée par ksmbd-tools", () => {
    const d = K("[global]\r\n\tworkgroup = WG\r\n");
    expect(d.errors!.map((e) => e.line)).toEqual([1, 2]);
    expect(d.errors![0]!.reason).toContain("CR");
  });
  it("ligne vide contenant seulement « \\r » : rejetée elle aussi", () => {
    expect(K("[s]\n\tpath = /t\n\r\n").errors!.map((e) => e.line)).toEqual([3]);
  });
  it("texte après « ] » : pas une section, erreur sans « = »", () => {
    const d = K("[s] partage\n\tpath = /t\n");
    expect(d.errors!.map((e) => e.line)).toEqual([1, 2]); // la 2e ligne n'a plus de section
    expect(d.sections).toEqual([]);
  });
  it("commentaire après « ] » : section valide", () => {
    expect(K("[s] ; mon partage\n\tpath = /t\n").errors).toEqual([]);
  });
  it("nom de section non rogné, « [ » interdit, nom > 63 octets refusé", () => {
    expect(K("[ data ]\n\tpath = /t\n").sections.map((s) => s.name)).toEqual([" data "]);
    expect(K("[a[b]\n").errors).toHaveLength(1);
    expect(K(`[${"x".repeat(64)}]\n`).errors).toHaveLength(1);
    expect(K(`[${"x".repeat(63)}]\n`).errors).toEqual([]);
  });
  it("« [x]y = z » est une clé pour ksmbd-tools, pas une section", () => {
    const d = K("[s]\n[x]y = z\n");
    expect(d.errors).toEqual([]);
    expect(getValue(findSection(d, "s"), "[x]y")).toBe("z");
  });
  it("« ; » ou « # » dans la clé, clé vide : fichier rejeté", () => {
    expect(K("[s]\na#b = c\n").errors).toHaveLength(1);
    expect(K("[s]\na;b = c\n").errors).toHaveLength(1);
    expect(K("[s]\n = c\n").errors![0]!.reason).toContain("clé vide");
  });
  it("espaces gardés par ksmbd-tools avant un commentaire : signalés pour path, pas pour comment", () => {
    const d = K("[s]\n\tpath = /tank/a   ; principal\n\tcomment = a ; b\n");
    expect(getValue(findSection(d, "s"), "path")).toBe("/tank/a");
    expect(d.warnings).toHaveLength(1);
    expect(d.warnings![0]!.reason).toContain("il lit « /tank/a    »"); // 3 espaces gardés + celui du texte
    expect(d.truncated!.map((t) => t.key)).toEqual(["path", "comment"]);
  });
  it("espaces en fin de ligne sur force user : signalés", () => {
    expect(K("[s]\n\tpath = /t\n\tforce user = svc \n").warnings).toHaveLength(1);
  });
  it("comportement inchangé pour un fichier ordinaire", () => {
    const d = K("; c\n[global]\n\tworkgroup = WG\n[d1]\n\tpath = /tank/d1\n\tvalid users = alice, @staff\n\tread only = no\n\tread only = yes\n");
    expect(d.errors).toEqual([]);
    expect(d.warnings).toEqual([]);
    expect(getValue(findSection(d, "d1"), "read only")).toBe("no");
  });
});

describe("ksmbdWriteIssues : contrôles ajoutés", () => {
  const doc = (entries: { key: string; value: string }[], name = "d1"): IniDocument => ({
    flavor: "ksmbd",
    sections: [{ name: "global", flavor: "ksmbd", entries: [] }, { name, flavor: "ksmbd", entries }],
  });
  it("partage sans path (nouveau partage pas encore rempli)", () => {
    const issues = ksmbdWriteIssues(doc([{ key: "path", value: "" }, { key: "read only", value: "no" }]));
    expect(issues.map((i) => i.reason).join("\n")).toContain("partage sans path");
  });
  it("[global] et [ipc$] n'ont pas besoin de path", () => {
    expect(ksmbdWriteIssues(doc([], "IPC$")).filter((i) => i.key === "path")).toEqual([]);
  });
  it("espace final dans path", () => {
    expect(ksmbdWriteIssues(doc([{ key: "path", value: "/tank/d1 " }]))[0]!.reason).toContain("espace en fin de valeur");
  });
  it("« ; » au milieu d'une clé, « [ » dans un nom de section", () => {
    const r = ksmbdWriteIssues(doc([{ key: "path", value: "/t" }, { key: "veto;files", value: "x" }], "a[b")).map((i) => i.reason).join("\n");
    expect(r).toContain("« ; »");
    expect(r).toContain("« [ »");
  });
});

describe("conversion : une clé d'accès non représentable est bloquante", () => {
  it("valid users avec « # » : retirée ET bloquante (le partage s'ouvrirait à tous)", () => {
    const r = convertSambaToKsmbd(parseIni("[d]\n path = /t\n valid users = alice #bob\n"), defaultConversionOptions());
    expect(getValue(findSection(r.doc, "d"), "valid users")).toBeUndefined();
    expect(r.blocking.join("\n")).toContain("valid users");
  });
  it("comment avec « ; » : tronqué sans bloquer", () => {
    const r = convertSambaToKsmbd(parseIni("[d]\n path = /t\n comment = Docs ; vieux\n"), defaultConversionOptions());
    expect(getValue(findSection(r.doc, "d"), "comment")).toBe("Docs");
    expect(r.blocking).toEqual([]);
  });
});

// ------------------------------------------------------------------ restauration de sauvegarde

const bundleOf = (over: Partial<SmbConfigBackupBundle> = {}): SmbConfigBackupBundle => ({
  schemaVersion: BACKUP_SCHEMA_VERSION,
  id: "2026-12-01T00-00-00Z_t",
  name: "t",
  reason: "uploaded",
  createdAt: "2026-12-01T00:00:00.000Z",
  hostname: "x",
  activeBackend: "none",
  smbConfPath: "/etc/samba/smb.conf",
  ksmbdConfPath: KSMBD_CONF,
  samba: { smbConf: null, registryConf: null },
  ksmbd: { ksmbdConf: "[global]\n\tworkgroup = WG\n" },
  ...over,
});

/** Gestionnaire dont le serveur est simulé : scripts et écritures enregistrés, résultats choisis. */
class FakeBackups extends SmbConfigBackupManager {
  scripts: { script: string; args: string[] }[] = [];
  written: string[] = [];
  restoreCalls: string[] = [];
  constructor(private bundles: Record<string, SmbConfigBackupBundle>, private reloadCode = 0) {
    super(undefined as any);
  }
  override async readBackup(id: string) {
    return { ...this.bundles[id]!, id };
  }
  override async createBackup(_o: CreateBackupOptions = {}) {
    const b = bundleOf({ id: "pre", reason: "auto-before-restore" });
    this.bundles.pre = b;
    return b;
  }
  override async restoreBackup(id: string, opts: Parameters<SmbConfigBackupManager["restoreBackup"]>[1]) {
    this.restoreCalls.push(id);
    return super.restoreBackup(id, opts);
  }
  protected override async run(script: string, args: string[] = []): Promise<RunResult> {
    this.scripts.push({ script, args });
    if (script.includes("mktemp")) return { code: 0, out: "/run/cockpit-file-sharing/work.abc\n", err: "" };
    if (script.includes("reload-or-restart")) return { code: this.reloadCode, out: "", err: this.reloadCode ? "Job for ksmbd.service failed" : "" };
    return { code: 0, out: "", err: "" };
  }
  protected override async writeFile(path: string): Promise<void> {
    this.written.push(path);
  }
}

describe("restauration de sauvegarde", () => {
  const opts = { restoreSamba: false, restoreKsmbd: true, switchToBackupBackend: false, persistAtBoot: false };
  it("le chemin noté dans un backup téléversé n'est jamais la cible : ksmbd.conf local", async () => {
    const m = new FakeBackups({ evil: bundleOf({ ksmbdConfPath: "/etc/sudoers" }) });
    const r = await m.restoreBackup("evil", opts);
    expect(r.ok).toBe(true);
    const targets = m.scripts.filter((s) => s.script.includes("mv -f")).map((s) => s.args[1]);
    expect(targets).toEqual([KSMBD_CONF]);
    expect(r.warnings.join("\n")).toContain("/etc/sudoers");
  });
  it("ksmbd.conf que ksmbd-tools rejetterait : refusé avant toute écriture", async () => {
    const m = new FakeBackups({ bad: bundleOf({ ksmbd: { ksmbdConf: "[global]\nligne sans egal\n" } }) });
    const r = await m.restoreBackup("bad", opts);
    expect(r.ok).toBe(false);
    expect(r.error).toContain("ligne 2");
    expect(m.written).toEqual([]);
    expect(m.scripts).toEqual([]);
  });
  it("le moteur actif refuse la configuration restaurée : retour au backup de sécurité", async () => {
    const m = new FakeBackups({ b: bundleOf() }, 1);
    const r = await m.restoreBackup("b", opts);
    expect(r.ok).toBe(false);
    expect(r.error).toContain("Job for ksmbd.service failed");
    expect(m.restoreCalls).toEqual(["b", "pre"]);
  });
});

// ------------------------------------------------------------------ sonde du commutateur

describe("sonde Samba/ksmbd : comptes illisibles signalés", () => {
  it("parseBackendProbe : une liste en erreur ne produit pas d'écart de comptes", () => {
    const st = parseBackendProbe("samba_users_error=pdbedit -L : denied\n--samba-users\n--ksmbd-users\neti\n");
    expect(st.sambaUsersError).toContain("denied");
    expect(st.missingSambaUsers).toEqual([]);
    expect(st.ksmbdUsersError).toBeUndefined();
  });
  it("script réel : pdbedit en échec et ksmbdpwd.db illisible", async () => {
    const bin = mkdtempSync(join(tmpdir(), "cfs-pdb-"));
    writeFileSync(join(bin, "pdbedit"), "#!/bin/sh\necho 'passdb: Permission denied' >&2\nexit 1\n");
    chmodSync(join(bin, "pdbedit"), 0o755);
    class LocalSwitcher extends SmbBackendSwitcher {
      constructor() {
        super(undefined as any);
      }
      protected override async run(script: string, args: string[] = []): Promise<RunResult> {
        // ksmbdpwd.db remplacé par un dossier : cut échoue même en root
        const a = args.map((x) => (x === "/etc/ksmbd/ksmbdpwd.db" ? bin : x));
        const r = spawnSync("bash", ["-c", script, "bash", ...a], { env: { PATH: `${bin}:/usr/bin:/bin` }, encoding: "utf8" });
        return { code: r.status ?? 1, out: r.stdout, err: r.stderr };
      }
    }
    const st = await new LocalSwitcher().probe("/nonexistent/smb.conf");
    expect(st.sambaUsersError).toContain("Permission denied");
    expect(st.ksmbdUsersError).toContain("illisible");
    expect(st.sambaUsers).toEqual([]);
  });
});
