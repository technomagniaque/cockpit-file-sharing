import { describe, it, expect } from "vitest";
import {
  BACKUP_SCHEMA_VERSION,
  backupReasonLabel,
  isSafeBackupId,
  makeBackupId,
  parseBackupBundleJson,
  prepareUploadedBundle,
  serializeBackupBundle,
  slugifyBackupName,
  summarizeBackupBundle,
  type SmbConfigBackupBundle,
} from "./smb-config-backups";

const SAMPLE_BUNDLE: SmbConfigBackupBundle = {
  schemaVersion: BACKUP_SCHEMA_VERSION,
  id: "2026-11-23T22-15-00Z_strict-sync-no",
  name: "strict-sync-no",
  reason: "manual",
  createdAt: "2026-11-23T22:15:00.000Z",
  hostname: "debian13zfs1",
  activeBackend: "samba",
  smbConfPath: "/etc/samba/smb.conf",
  ksmbdConfPath: "/etc/ksmbd/ksmbd.conf",
  samba: {
    smbConf: "[global]\n\tinclude = registry\n",
    registryConf: "[global]\n\tstrict sync = no\n\taio write size = 1\n",
  },
  ksmbd: {
    ksmbdConf: "[global]\n\tworkgroup = WORKGROUP\n",
  },
};

describe("smb-config-backups", () => {
  it("valide et rejette correctement les identifiants de backup (anti path traversal)", () => {
    expect(isSafeBackupId("2026-11-23T22-15-00Z_strict-sync-no")).toBe(true);
    expect(isSafeBackupId("backup_1.2-test")).toBe(true);
    expect(isSafeBackupId("../etc/passwd")).toBe(false);
    expect(isSafeBackupId("foo/bar")).toBe(false);
    expect(isSafeBackupId("foo\\bar")).toBe(false);
    expect(isSafeBackupId("..")).toBe(false);
    expect(isSafeBackupId("a b c")).toBe(false);
    expect(isSafeBackupId("test;rm -rf /")).toBe(false);
    expect(isSafeBackupId("")).toBe(false);
  });

  it("génère un ID horodaté propre à partir d'un nom accentué ou libre", () => {
    expect(slugifyBackupName("Été XigmaNAS / strict sync = no !")).toBe("ete-xigmanas-strict-sync-no");
    const id = makeBackupId("Test Débit Dolphin", new Date("2026-11-23T22:15:00.000Z"));
    expect(id).toBe("2026-11-23T22-15-00Z_test-debit-dolphin");
    expect(isSafeBackupId(id)).toBe(true);
  });

  it("sérialise puis re-parse un bundle complet sans perte", () => {
    const raw = serializeBackupBundle(SAMPLE_BUNDLE);
    const parsed = parseBackupBundleJson(raw);
    expect(parsed).toEqual(SAMPLE_BUNDLE);

    const summary = summarizeBackupBundle(parsed, raw.length);
    expect(summary.hasSambaConf).toBe(true);
    expect(summary.hasSambaRegistry).toBe(true);
    expect(summary.hasKsmbdConf).toBe(true);
    expect(summary.activeBackend).toBe("samba");
    expect(summary.sizeBytes).toBe(raw.length);
  });

  it("prépare un bundle téléversé avec motif uploaded et nouvel ID sûr", () => {
    const raw = serializeBackupBundle(SAMPLE_BUNDLE);
    const uploaded = prepareUploadedBundle(raw, "Mon Profil Importé", new Date("2026-11-23T23:00:00.000Z"));
    expect(uploaded.reason).toBe("uploaded");
    expect(uploaded.name).toBe("Mon Profil Importé");
    expect(uploaded.id).toBe("2026-11-23T23-00-00Z_upload-mon-profil-importe");
    expect(isSafeBackupId(uploaded.id)).toBe(true);
    expect(uploaded.samba.registryConf).toContain("strict sync = no");
  });

  it("rejette les fichiers JSON malformés, de mauvaise version ou vides", () => {
    expect(() => parseBackupBundleJson("")).toThrow(/vide/);
    expect(() => parseBackupBundleJson("{invalid")).toThrow(/JSON/);
    expect(() => parseBackupBundleJson(JSON.stringify({ schemaVersion: 99 }))).toThrow(/Version/);
    expect(() =>
      parseBackupBundleJson(
        JSON.stringify({
          schemaVersion: 1,
          samba: { smbConf: null, registryConf: null },
          ksmbd: { ksmbdConf: null },
        })
      )
    ).toThrow(/aucun fichier/);
  });

  it("fournit des libellés français lisibles pour chaque raison de backup", () => {
    expect(backupReasonLabel("manual")).toBe("Manuel");
    expect(backupReasonLabel("auto-before-switch")).toContain("bascule");
    expect(backupReasonLabel("auto-before-restore")).toContain("restauration");
    expect(backupReasonLabel("uploaded")).toContain("upload");
  });
});
