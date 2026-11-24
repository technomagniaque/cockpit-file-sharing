import { describe, it, expect } from "vitest";
import { findSection, getValue } from "@/tabs/ksmbd/ini";
import { defaultXigmaNasImportOptions, importXigmaNasXml } from "./xigmanas-import";

const SAMPLE_XIGMANAS_V53_XML = `<?xml version="1.0"?>
<xigmanas>
  <version>53</version>
  <system>
    <hostname>nas-test</hostname>
  </system>
  <samba>
    <enable type="bool">1</enable>
    <security>user</security>
    <netbiosname>nas-test</netbiosname>
    <workgroup>WORKGROUP</workgroup>
    <serverdesc>NAS ZFS Test</serverdesc>
    <minprotocol>SMB2_10</minprotocol>
    <maxprotocol>SMB3</maxprotocol>
    <doscharset>CP850</doscharset>
    <unixcharset>UTF-8</unixcharset>
    <loglevel>1</loglevel>
    <guestaccount>ftp</guestaccount>
    <maptoguest>Never</maptoguest>
    <aio type="bool">1</aio>
    <aiorsize>1024</aiorsize>
    <aiowsize>1024</aiowsize>
    <easupport type="bool">1</easupport>
    <storedosattributes type="bool">1</storedosattributes>
    <mapdosattributes type="bool">1</mapdosattributes>
    <storealternatedatastreams type="bool">1</storealternatedatastreams>
    <storentfsacls type="bool">1</storentfsacls>
    <largereadwrite type="bool">1</largereadwrite>
    <sndbuf>65536</sndbuf>
    <rcvbuf>65536</rcvbuf>
    <auxparam>strict sync = no</auxparam>
    <auxparam>use sendfile = yes</auxparam>
    <auxparam>server multi channel support = yes</auxparam>
    <share>
      <uuid>11111111-1111-1111-1111-111111111111</uuid>
      <name>d1</name>
      <path>/H1/d1</path>
      <comment>Donnees principales</comment>
      <browseable type="bool">1</browseable>
      <readonly type="bool">0</readonly>
      <guest type="bool">0</guest>
      <inheritpermissions type="bool">1</inheritpermissions>
      <recyclebin type="bool">1</recyclebin>
      <hidedotfiles type="bool">1</hidedotfiles>
      <shadowcopy type="bool">1</shadowcopy>
      <shadowformat>auto-%Y%m%d-%H%M%S</shadowformat>
      <zfsacl type="bool">1</zfsacl>
      <storealternatedatastreams type="bool">1</storealternatedatastreams>
      <storentfsacls type="bool">1</storentfsacls>
      <mapdosattributes type="bool">1</mapdosattributes>
      <fruit type="bool">1</fruit>
      <vfs_fruit_resource>file</vfs_fruit_resource>
      <vfs_fruit_metadata>stream</vfs_fruit_metadata>
      <vfs_fruit_locking>none</vfs_fruit_locking>
      <vfs_fruit_encoding>native</vfs_fruit_encoding>
      <vfs_fruit_time_machine type="bool">1</vfs_fruit_time_machine>
      <forceuser>eti</forceuser>
      <forcegroup>users</forcegroup>
      <auxparam>vfs objects = zfsacl streams_xattr</auxparam>
      <auxparam>aio write behind = /*.tmp/</auxparam>
    </share>
    <share>
      <name>legacy</name>
      <path>/mnt/pool1/media</path>
      <readonly type="bool">1</readonly>
      <guest type="bool">1</guest>
    </share>
  </samba>
</xigmanas>`;

describe("xigmanas-import", () => {
  it("importe un XML XigmaNAS v53 complet avec auxparam, AIO, shadowcopy, fruit et adaptation FreeBSD→Linux", () => {
    const res = importXigmaNasXml(SAMPLE_XIGMANAS_V53_XML, defaultXigmaNasImportOptions());

    expect(res.shareCount).toBe(2);
    expect(res.auxParamCount).toBe(5);

    const g = findSection(res.doc, "global")!;
    expect(g).toBeDefined();
    expect(getValue(g, "workgroup")).toBe("WORKGROUP");
    expect(getValue(g, "server string")).toBe("NAS ZFS Test");
    expect(getValue(g, "server min protocol")).toBe("SMB2_10");
    expect(getValue(g, "server max protocol")).toBe("SMB3");
    expect(getValue(g, "aio read size")).toBe("1024");
    expect(getValue(g, "aio write size")).toBe("1024");
    expect(getValue(g, "strict sync")).toBe("no");
    expect(getValue(g, "use sendfile")).toBe("yes");
    expect(getValue(g, "server multi channel support")).toBe("yes");
    // Adaptation FreeBSD -> Linux : ftp -> nobody
    expect(getValue(g, "guest account")).toBe("nobody");
    // sndbuf/rcvbuf ignorés par défaut sur Linux moderne
    expect(getValue(g, "socket options")).toBeUndefined();

    const d1 = findSection(res.doc, "d1")!;
    expect(d1).toBeDefined();
    // /H1/d1 ne commence pas par /mnt → conservé tel quel
    expect(getValue(d1, "path")).toBe("/H1/d1");
    expect(getValue(d1, "read only")).toBe("no");
    expect(getValue(d1, "guest ok")).toBe("no");
    expect(getValue(d1, "inherit permissions")).toBe("yes");
    expect(getValue(d1, "force user")).toBe("eti");
    expect(getValue(d1, "force group")).toBe("users");
    expect(getValue(d1, "shadow:format")).toBe("auto-%Y%m%d-%H%M%S");
    expect(getValue(d1, "shadow:snapdir")).toBe(".zfs/snapshot");
    expect(getValue(d1, "fruit:resource")).toBe("file");
    expect(getValue(d1, "fruit:metadata")).toBe("stream");
    expect(getValue(d1, "fruit:time machine")).toBe("yes");
    expect(getValue(d1, "aio write behind")).toBe("/*.tmp/");

    // zfsacl remplacé par acl_xattr sous Linux, sans doublon
    const vfs = (getValue(d1, "vfs objects") ?? "").split(/\s+/);
    expect(vfs).not.toContain("zfsacl");
    expect(vfs).toContain("acl_xattr");
    expect(vfs).toContain("streams_xattr");
    expect(vfs).toContain("shadow_copy2");
    expect(vfs).toContain("recycle");
    expect(vfs).toContain("fruit");

    // Remapping de chemin /mnt/pool1/media -> /pool1/media
    const legacy = findSection(res.doc, "legacy")!;
    expect(getValue(legacy, "path")).toBe("/pool1/media");
    expect(getValue(legacy, "read only")).toBe("yes");
    expect(getValue(legacy, "guest ok")).toBe("yes");
  });

  it("gère aussi les balises auto-fermantes <aio/> de NAS4Free / XigmaNAS ancien", () => {
    const oldXml = `<nas4free>
      <samba>
        <workgroup>LAB</workgroup>
        <aio/>
        <aiorsize>4096</aiorsize>
        <aiowsize>4096</aiowsize>
        <share>
          <name>public</name>
          <path>/mnt/tank/pub</path>
          <guest/>
          <browseable/>
        </share>
      </samba>
    </nas4free>`;
    const res = importXigmaNasXml(oldXml, {
      ...defaultXigmaNasImportOptions(),
      stripPathPrefix: "/mnt/tank",
      replacePathPrefix: "/H1",
    });
    const g = findSection(res.doc, "global")!;
    expect(getValue(g, "aio read size")).toBe("4096");
    const pub = findSection(res.doc, "public")!;
    expect(getValue(pub, "path")).toBe("/H1/pub");
    expect(getValue(pub, "guest ok")).toBe("yes");
    expect(getValue(pub, "browseable")).toBe("yes");
  });

  it("rejette proprement un fichier compressé/chiffré ou sans section <samba>", () => {
    expect(() => importXigmaNasXml("Salted__binary_encrypted_payload")).toThrow(/XML/);
    expect(() => importXigmaNasXml("<xigmanas><system/></xigmanas>")).toThrow(/<samba>/);
  });

  it("conserve SO_SNDBUF/SO_RCVBUF uniquement si keepSocketBuffers est activé", () => {
    const res = importXigmaNasXml(SAMPLE_XIGMANAS_V53_XML, {
      ...defaultXigmaNasImportOptions(),
      keepSocketBuffers: true,
    });
    const g = findSection(res.doc, "global")!;
    expect(getValue(g, "socket options")).toContain("SO_SNDBUF=65536");
    expect(getValue(g, "socket options")).toContain("SO_RCVBUF=65536");
  });
});
