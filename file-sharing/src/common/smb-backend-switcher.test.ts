import { describe, it, expect } from "vitest";
import { findSection, getValue } from "@/tabs/ksmbd/ini";
import {
  convertKsmbdToSamba,
  defaultKsmbdToSambaOptions,
  parseBackendProbe,
} from "./smb-backend-switcher";

const SAMPLE_KSMBD_CONF = `[global]
    server string = debian13zfs1
    workgroup = WORKGROUP
    server min protocol = SMB2_10
    server max protocol = SMB3_11
    server multi channel support = yes
    smb2 leases = no
    durable handles = no
    smb3 encryption = auto
    server signing = auto
    smbd max io size = 8388608
    ipc timeout = 30

[d1]
    path = /H1/d1
    read only = no
    valid users = eti
    oplocks = no
    crossmnt = yes
    vfs objects = streams_xattr
    create mask = 0664
    directory mask = 0775

[tm]
    path = /H1/tm
    read only = no
    time machine = yes
    time machine max size = 2T
`;

describe("convertKsmbdToSamba", () => {
  it("convertit ksmbd.conf vers Samba avec strict sync = no, AIO et io_uring activés", () => {
    const res = convertKsmbdToSamba(SAMPLE_KSMBD_CONF, defaultKsmbdToSambaOptions());

    const g = findSection(res.doc, "global")!;
    expect(getValue(g, "workgroup")).toBe("WORKGROUP");
    expect(getValue(g, "server min protocol")).toBe("SMB2_10");
    expect(getValue(g, "server max protocol")).toBe("SMB3_11");
    expect(getValue(g, "server smb encrypt")).toBe("desired");
    expect(getValue(g, "server signing")).toBe("auto");
    // Options strictement ksmbd retirées
    expect(getValue(g, "smbd max io size")).toBeUndefined();
    expect(getValue(g, "ipc timeout")).toBeUndefined();
    // Options Async / ZFS ajoutées
    expect(getValue(g, "strict sync")).toBe("no");
    expect(getValue(g, "sync always")).toBe("no");
    expect(getValue(g, "aio read size")).toBe("1");
    expect(getValue(g, "aio write size")).toBe("1");
    expect(getValue(g, "use sendfile")).toBe("yes");
    expect(getValue(g, "vfs objects")).toContain("io_uring");
    // Options NAS SMB3 pur
    expect(getValue(g, "disable netbios")).toBe("yes");
    expect(getValue(g, "load printers")).toBe("no");

    // Partage d1
    const d1 = findSection(res.doc, "d1")!;
    expect(getValue(d1, "path")).toBe("/H1/d1");
    expect(getValue(d1, "valid users")).toBe("eti");
    expect(getValue(d1, "oplocks")).toBe("no");
    expect(getValue(d1, "crossmnt")).toBeUndefined();
    expect(getValue(d1, "vfs objects")).toContain("streams_xattr");
    expect(getValue(d1, "vfs objects")).toContain("io_uring");

    // Partage Time Machine traduit vers fruit:time machine
    const tm = findSection(res.doc, "tm")!;
    expect(getValue(tm, "fruit:time machine")).toBe("yes");
    expect(getValue(tm, "fruit:time machine max size")).toBe("2T");
    expect(getValue(tm, "vfs objects")).toContain("fruit");
  });

  it("n'ajoute pas strict sync = no si enableAsyncStrictSyncNo vaut false", () => {
    const res = convertKsmbdToSamba(SAMPLE_KSMBD_CONF, {
      enableAsyncStrictSyncNo: false,
      keepDualNfsSafe: true,
      nasPureSmb3: false,
    });
    const g = findSection(res.doc, "global")!;
    expect(getValue(g, "strict sync")).toBeUndefined();
    expect(getValue(g, "disable netbios")).toBeUndefined();
  });
});

describe("parseBackendProbe", () => {
  it("détecte le moteur actif, les utilisateurs manquants et le lien wsdd2", () => {
    const sample = [
      "samba_inst=1",
      "samba_unit=smbd.service",
      "samba_active=0",
      "samba_enabled=0",
      "ksmbd_inst=1",
      "ksmbd_active=1",
      "ksmbd_enabled=1",
      "ksmbd_conf=1",
      "smb_conf=1",
      "port445=ksmbd",
      "wsdd2_binds=ksmbd.service",
      "--samba-users",
      "backup:1002:Backup",
      "--ksmbd-users",
      "eti",
      "backup",
    ].join("\n");

    const st = parseBackendProbe(sample);
    expect(st.activeBackend).toBe("ksmbd");
    expect(st.sambaInstalled).toBe(true);
    expect(st.sambaService).toBe("smbd.service");
    expect(st.ksmbdActive).toBe(true);
    expect(st.ksmbdEnabled).toBe(true);
    expect(st.port445Holder).toBe("ksmbd");
    expect(st.wsdd2BoundTo).toBe("ksmbd.service");
    expect(st.sambaUsers).toEqual(["backup"]);
    expect(st.ksmbdUsers).toEqual(["eti", "backup"]);
    expect(st.missingSambaUsers).toEqual(["eti"]);
    expect(st.missingKsmbdUsers).toEqual([]);
  });

  it("identifie le cas de conflit où les deux moteurs sont actifs", () => {
    const st = parseBackendProbe("samba_active=1\nksmbd_active=1\n");
    expect(st.activeBackend).toBe("both");
  });
});
