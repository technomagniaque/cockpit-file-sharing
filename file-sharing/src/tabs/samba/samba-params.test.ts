import { describe, it, expect } from "vitest";
import {
  applySambaPreset,
  findSambaParam,
  normalizeSambaKey,
  sambaParams,
  sambaParamsFor,
  sambaPresets,
  sambaValueWarning,
} from "./samba-params";

describe("samba-params catalog", () => {
  it("contient les paramètres critiques Async/ZFS, performance, VFS, sécurité et macOS", () => {
    const requiredKeys = [
      "strict sync",
      "sync always",
      "aio read size",
      "aio write size",
      "aio write behind",
      "aio max threads",
      "use sendfile",
      "min receivefile size",
      "server multi channel support",
      "smb2 max read",
      "smb2 max write",
      "smb2 max trans",
      "smb2 max credits",
      "smb2 leases",
      "oplocks",
      "level2 oplocks",
      "kernel oplocks",
      "posix locking",
      "vfs objects",
      "server min protocol",
      "server max protocol",
      "server smb encrypt",
      "server signing",
      "valid users",
      "force user",
      "force group",
      "create mask",
      "directory mask",
      "store dos attributes",
      "ea support",
      "fruit:metadata",
      "fruit:resource",
      "shadow:snapdir",
      "shadow:format",
      "recycle:repository",
    ];
    for (const key of requiredKeys) {
      expect(findSambaParam(key), `paramètre manquant: ${key}`).toBeDefined();
    }
    expect(sambaParams.length).toBeGreaterThanOrEqual(80);
  });

  it("normalise les clés indépendamment de la casse et des espaces", () => {
    expect(normalizeSambaKey("Strict   Sync")).toBe("strictsync");
    expect(findSambaParam("STRICT SYNC")?.key).toBe("strict sync");
    expect(findSambaParam("AIO Write Size")?.key).toBe("aio write size");
  });

  it("filtre correctement par portée global vs share", () => {
    const globalKeys = new Set(sambaParamsFor("global").map((p) => p.key));
    const shareKeys = new Set(sambaParamsFor("share").map((p) => p.key));
    expect(globalKeys.has("strict sync")).toBe(true);
    expect(shareKeys.has("strict sync")).toBe(true);
    expect(globalKeys.has("server min protocol")).toBe(true);
    expect(shareKeys.has("server min protocol")).toBe(false);
    expect(shareKeys.has("valid users")).toBe(true);
    expect(globalKeys.has("valid users")).toBe(false);
  });

  it("signale les avertissements de validation attendus", () => {
    const strictSync = findSambaParam("strict sync")!;
    expect(sambaValueWarning(strictSync, "no")).toContain("asynchrone");
    expect(sambaValueWarning(strictSync, "yes")).toBeUndefined();

    const createMask = findSambaParam("create mask")!;
    expect(sambaValueWarning(createMask, "0664")).toBeUndefined();
    expect(sambaValueWarning(createMask, "0899")).toContain("octal");

    const aioRead = findSambaParam("aio read size")!;
    expect(sambaValueWarning(aioRead, "1")).toBeUndefined();
    expect(sambaValueWarning(aioRead, "abc")).toContain("Entier");

    const validUsers = findSambaParam("valid users")!;
    expect(sambaValueWarning(validUsers, "/H1/d1")).toContain("chemin");
    expect(sambaValueWarning(validUsers, "eti @smbusers")).toBeUndefined();

    const minRecv = findSambaParam("min receivefile size")!;
    expect(
      sambaValueWarning(minRecv, "16384", { "server smb encrypt": "required" })
    ).toContain("chiffrement");
    expect(
      sambaValueWarning(minRecv, "16384", { "server smb encrypt": "desired" })
    ).toBeUndefined();
  });

  it("applique le préréglage zfs-async-strict-sync-no de façon immuable sans dupliquer vfs objects", () => {
    const preset = sambaPresets.find((p) => p.id === "zfs-async-strict-sync-no")!;
    const before: Record<string, string> = {
      "vfs objects": "shadow_copy2 streams_xattr",
      "strict sync": "yes",
    };
    const after = applySambaPreset(before, preset, "global");

    // Immutabilité
    expect(before["strict sync"]).toBe("yes");
    expect(before["vfs objects"]).toBe("shadow_copy2 streams_xattr");

    // Valeurs appliquées
    expect(after["strict sync"]).toBe("no");
    expect(after["sync always"]).toBe("no");
    expect(after["aio read size"]).toBe("1");
    expect(after["aio write size"]).toBe("1");
    expect(after["use sendfile"]).toBe("yes");
    expect(after["vfs objects"]).toBe("shadow_copy2 streams_xattr io_uring");

    // Idempotence sur vfs objects
    const afterTwice = applySambaPreset(after, preset, "global");
    expect(afterTwice["vfs objects"]).toBe("shadow_copy2 streams_xattr io_uring");
  });

  it("n'applique pas les paramètres uniquement globaux lors d'un préréglage en portée share", () => {
    const preset = sambaPresets.find((p) => p.id === "dual-nfs-safe")!;
    const afterShare = applySambaPreset({}, preset, "share");
    expect(afterShare["oplocks"]).toBe("no");
    expect(afterShare["posix locking"]).toBe("no");
    // smb2 leases est global uniquement
    expect(afterShare["smb2 leases"]).toBeUndefined();
  });
});
