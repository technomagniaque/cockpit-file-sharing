/**
 * Tests des corrections de la campagne d'amélioration du 2026-11-30 (Claude).
 * Les scripts shell de KsmbdManager sont exécutés pour de vrai dans bash.
 */
import { describe, it, expect } from "vitest";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseIni, serializeIni, getValue, findSection, ksmbdWriteIssues, type IniDocument } from "./ini";
import { KsmbdManager, type RunResult } from "./ksmbd-manager";
import { convertSambaToKsmbd, defaultConversionOptions, shellQuote } from "./samba-to-ksmbd";
import { dangerousReason } from "@/common/smb-safety";

/** KsmbdManager dont les scripts tournent dans un bash local (pas de serveur Cockpit). */
class LocalManager extends KsmbdManager {
  scripts: string[] = [];
  constructor(confPath: string) {
    super(undefined as any, confPath);
  }
  override async run(script: string, args: string[] = []): Promise<RunResult> {
    this.scripts.push(script);
    const r = spawnSync("bash", ["-c", script, "bash", ...args], { env: { PATH: "/usr/bin:/bin" }, encoding: "utf8" });
    return { code: r.status ?? 1, out: r.stdout, err: r.stderr };
  }
}

describe("smb.conf : une valeur finissant par « \\ » n'avale pas la directive suivante", () => {
  it("valid users reste en place", () => {
    const doc: IniDocument = {
      flavor: "samba",
      sections: [{ name: "data", entries: [{ key: "comment", value: "Partage C:\\ \\" }, { key: "valid users", value: "alice" }] }],
    };
    const back = parseIni(serializeIni(doc), "samba");
    expect(getValue(findSection(back, "data"), "valid users")).toBe("alice");
    expect(getValue(findSection(back, "data"), "comment")).toBe("Partage C:");
  });
  it("ksmbd.conf (pas de continuation) : la valeur est écrite telle quelle", () => {
    const doc = parseIni("[s]\n\tpath = /tank/s\n", "ksmbd");
    findSection(doc, "s")!.entries.push({ key: "comment", value: "a\\" });
    expect(serializeIni(doc)).toContain("comment = a\\");
  });
});

describe("ksmbdWriteIssues : ce que ksmbd-tools lirait autrement qu'affiché", () => {
  it("rien à signaler pour une configuration ordinaire", () => {
    expect(ksmbdWriteIssues(parseIni("[global]\n\tworkgroup = WG\n[d1]\n\tpath = /tank/d1\n\tvalid users = alice, @staff\n", "ksmbd"))).toEqual([]);
  });
  it("« # » ou « ; » dans un chemin (partagerait le dossier parent)", () => {
    const doc = parseIni("[d1]\n\tpath = /tank/d1\n", "ksmbd");
    findSection(doc, "d1")!.entries[0]!.value = "/tank/a#b";
    const issues = ksmbdWriteIssues(doc);
    expect(issues).toHaveLength(1);
    expect(issues[0]!.reason).toContain("« /tank/a »");
  });
  it("clé invalide, caractère de contrôle, section en double ou trop longue", () => {
    const doc: IniDocument = {
      flavor: "ksmbd",
      sections: [
        { name: "a", flavor: "ksmbd", entries: [{ key: "x = y", value: "1" }, { key: "comment", value: "a\u0007" }] },
        { name: "A", flavor: "ksmbd", entries: [] },
        { name: "x".repeat(64), flavor: "ksmbd", entries: [] },
      ],
    };
    const reasons = ksmbdWriteIssues(doc).map((i) => i.reason).join("\n");
    expect(reasons).toContain("clé vide ou avec « = »");
    expect(reasons).toContain("caractère de contrôle");
    expect(reasons).toContain("en double");
    expect(reasons).toContain("trop long");
  });
});

describe("KsmbdManager : lecture et écriture de ksmbd.conf", () => {
  const dir = mkdtempSync(join(tmpdir(), "cfs-ksmbd-"));
  it("fichier absent : configuration vide, sans erreur", async () => {
    expect(await new LocalManager(join(dir, "absent.conf")).readConf()).toBe("");
  });
  it("fichier présent mais illisible : erreur au lieu d'une configuration vide", async () => {
    // un dossier à la place du fichier fait échouer cat, même en root
    await expect(new LocalManager(dir).readConf()).rejects.toThrow(/Lecture de ksmbd.conf impossible/);
  });
  it("refuse d'écrire un fichier que ksmbd-tools rejetterait, sans rien lancer", async () => {
    const p = join(dir, "ksmbd.conf");
    writeFileSync(p, "[global]\n\tworkgroup = WG\n");
    const m = new LocalManager(p);
    await expect(m.writeConf("[global]\nligne sans egal\n")).rejects.toThrow(/ksmbd-tools rejetterait/);
    await expect(m.writeConf("workgroup = WG\n[s]\n\tpath = /t\n")).rejects.toThrow(/avant toute section/);
    expect(m.scripts).toEqual([]);
  });
  it("ksmbdpwd.db illisible : signalé au lieu d'une liste de comptes vide", async () => {
    const m = new LocalManager(join(dir, "x.conf"));
    // remplace le chemin de la base par un dossier (cut échoue)
    const orig = m.run.bind(m);
    m.run = (s, a = []) => orig(s, a.map((x) => (x === "/etc/ksmbd/ksmbdpwd.db" ? dir : x)));
    const db = await m.userDb();
    expect(db.ksmbdUsers).toEqual([]);
    expect(db.ksmbdUsersError).toContain("illisible");
  });
  it("readSamba : registre illisible signalé, smb.conf illisible en erreur", async () => {
    const bin = mkdtempSync(join(tmpdir(), "cfs-net-"));
    writeFileSync(join(bin, "net"), "#!/bin/sh\necho 'Permission denied' >&2\nexit 1\n");
    chmodSync(join(bin, "net"), 0o755);
    const smb = join(dir, "smb.conf");
    writeFileSync(smb, "[global]\n\tworkgroup = WG\n");
    const m = new LocalManager(join(dir, "x.conf"));
    const orig = m.run.bind(m);
    m.run = (s, a = []) => orig(`export PATH="${bin}:$PATH"\n${s}`, a);
    const r = await m.readSamba(smb);
    expect(r.smbConf).toContain("workgroup");
    expect(r.registryError).toContain("Permission denied");
    await expect(m.readSamba(dir)).rejects.toThrow(/smb.conf/);
  });
});

describe("conversion Samba → ksmbd", () => {
  const conv = (t: string) => convertSambaToKsmbd(parseIni(t), defaultConversionOptions());
  it("comptes séparés par des virgules, groupes et comptes de domaine exclus, noms échappés", () => {
    const r = conv("[d]\n path = /t\n valid users = alice,bob @staff +grp DOM\\eve $(reboot)\n");
    const adds = r.followUp.filter((l) => l.startsWith("ksmbd.adduser"));
    expect(adds).toEqual(["ksmbd.adduser -a alice", "ksmbd.adduser -a bob", "ksmbd.adduser -a '$(reboot)'"]);
  });
  it("shellQuote neutralise les apostrophes", () => {
    expect(shellQuote("a'b")).toBe("'a'\\''b'");
    expect(spawnSync("bash", ["-c", `printf %s ${shellQuote("x'$(id)\"y")}`], { encoding: "utf8" }).stdout).toBe("x'$(id)\"y");
  });
  it("nom de partage invalide pour ksmbd : section ignorée et bloquante ; IPC$ ignoré sans bloquer", () => {
    const r = conv("[a;b]\n path = /t\n[IPC$]\n hosts allow = 10.0.0.0/8\n[ok]\n path = /u\n");
    expect(r.doc.sections.map((s) => s.name)).toEqual(["global", "ok"]);
    expect(r.blocking.join("\n")).toContain("[a;b]");
    expect(r.blocking.join("\n")).not.toContain("IPC$");
  });
  it("vfs objects séparés par des virgules : pas de doublon", () => {
    const o = defaultConversionOptions();
    const r = convertSambaToKsmbd(parseIni("[d]\n path = /t\n vfs objects = acl_xattr,streams_xattr\n fruit:time machine = yes\n"), o);
    const vfs = getValue(findSection(r.doc, "d"), "vfs objects")!;
    expect(vfs.split(/[\s,]+/).filter((m) => m === "streams_xattr")).toHaveLength(1);
  });
});

describe("smb-safety : modules chargés par chemin", () => {
  it("vfs objects ou idmap backend avec « / » : dangereux", () => {
    expect(dangerousReason("vfs objects", "fruit /tmp/x.so")).toContain("module");
    expect(dangerousReason("idmap config * : backend", "/srv/evil")).toContain("module");
    expect(dangerousReason("preload modules", "/tmp/a.so")).toContain("module");
  });
  it("cas légitimes non signalés", () => {
    expect(dangerousReason("vfs objects", "fruit streams_xattr acl_xattr")).toBeUndefined();
    expect(dangerousReason("passdb backend", "tdbsam:/var/lib/samba/private/passdb.tdb")).toBeUndefined();
  });
});

describe("bascule : persistance au démarrage vérifiée", () => {
  it("un échec de systemctl enable est signalé au lieu d'être annoncé comme fait", async () => {
    const { SmbBackendSwitcher } = await import("@/common/smb-backend-switcher");
    const sw = new SmbBackendSwitcher(undefined as any) as any;
    sw.run = async (script: string) =>
      script.includes("systemctl enable") ? { code: 1, out: "", err: "Failed to enable unit" } : { code: 0, out: "", err: "" };
    const steps: string[] = [];
    const warnings: string[] = [];
    await sw.persistAtBoot("ksmbd.service", "smbd.service", steps, warnings);
    expect(steps).toEqual([]);
    expect(warnings.join("\n")).toContain("Failed to enable unit");
  });
});
