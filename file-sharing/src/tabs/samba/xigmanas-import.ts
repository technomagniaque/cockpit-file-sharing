/**
 * Importation d'une sauvegarde XigmaNAS / NAS4Free non compressée et non chiffrée
 * au format XML (config-*.xml) vers une configuration Samba (smb.conf / net conf).
 *
 * Prend en charge toutes les balises <samba>, <share> et les directives libres
 * <auxparam> (où résident généralement les réglages de performance : strict sync,
 * aio, io_uring, smb2 max read/write, multicanal, etc.) et signale les écarts
 * FreeBSD → Linux Debian (zfsacl, guest account = ftp, préfixe /mnt/...).
 */
import { serializeIni, type IniDocument, type IniSection } from "@/tabs/ksmbd/ini";
import { normalizeSambaKey } from "./samba-params";

import { dangerousReason, findDangerousDirectives, type DangerousDirective } from "@/common/smb-safety";

/**
 * Nom de partage Samba valide : non vide, sans espace en bordure, sans caractère de contrôle
 * ni crochet (qui casserait la section), sans les caractères refusés par Windows, unique.
 */
export function sambaShareNameError(name: string, existing: string[] = []): string | undefined {
  if (!name.trim()) return "nom vide";
  if (name !== name.trim()) return "espace au début ou à la fin";
  // eslint-disable-next-line no-control-regex
  const bad = /[\x00-\x1f\x7f[\]\\/:*?"<>|;=]/.exec(name);
  if (bad) return `caractère interdit ${JSON.stringify(bad[0])}`;
  const low = name.toLowerCase();
  if (low === "global") return "« global » est réservé";
  if (existing.some((e) => e.toLowerCase() === low)) return "nom déjà utilisé (casse ignorée)";
  return undefined;
}

export interface XigmaNasImportOptions {
  /** Remplace un préfixe de chemin FreeBSD (ex. "/mnt") par le chemin Linux (ex. "") */
  stripPathPrefix: string;
  /** Préfixe de remplacement (ex. "" ou "/H1") */
  replacePathPrefix: string;
  /** Adapte les options spécifiques FreeBSD (ex. zfsacl → acl_xattr, guest=ftp → nobody) */
  adaptFreeBsdToLinux: boolean;
  /** Conserve SO_SNDBUF / SO_RCVBUF dans socket options (déconseillé sous Linux moderne) */
  keepSocketBuffers: boolean;
}

export const defaultXigmaNasImportOptions = (): XigmaNasImportOptions => ({
  stripPathPrefix: "/mnt",
  replacePathPrefix: "",
  adaptFreeBsdToLinux: true,
  keepSocketBuffers: false,
});

export interface XigmaNasReportLine {
  section: string;
  tag: string;
  value?: string;
  mapped?: string;
  /** danger : directive qui exécute une commande en root, à confirmer explicitement */
  level: "info" | "converted" | "warning" | "dropped" | "danger";
  note: string;
}

export interface XigmaNasImportResult {
  doc: IniDocument;
  text: string;
  report: XigmaNasReportLine[];
  shareCount: number;
  auxParamCount: number;
  warnings: string[];
  /** Directives qui exécutent des commandes en root : l'import doit les nommer et les faire confirmer */
  dangerousDirectives: DangerousDirective[];
}

interface SimpleXmlNode {
  tag: string;
  text: string;
  children: SimpleXmlNode[];
}

function decodeXmlEntities(s: string): string {
  return s
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
    .replace(/&#x([0-9a-fA-F]+);/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/&amp;/g, "&");
}

/**
 * Parseur XML autonome (sans dépendance DOM/npm, fonctionne en navigateur ET Node).
 * Gère commentaires, CDATA, balises auto-fermantes <flag/> et imbrication.
 */
function parseSimpleXml(xmlText: string): SimpleXmlNode {
  const cleaned = xmlText
    .replace(/^\uFEFF/, "")
    .replace(/<\?[\s\S]*?\?>/g, "")
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<!DOCTYPE[\s\S]*?>/gi, "")
    .trim();

  if (!cleaned.startsWith("<")) {
    throw new Error(
      "Le fichier ne ressemble pas à un XML non compressé/non chiffré (attendu : <xigmanas> ou <nas4free>)."
    );
  }

  const root: SimpleXmlNode = { tag: "__root__", text: "", children: [] };
  const stack: SimpleXmlNode[] = [root];
  const tokenRe = /<!\[CDATA\[([\s\S]*?)\]\]>|<(\/)?([A-Za-z_][\w:.-]*)([^>]*?)(\/)?>|([^<]+)/g;
  let m: RegExpExecArray | null;

  while ((m = tokenRe.exec(cleaned))) {
    const parent = stack[stack.length - 1]!;
    if (m[1] !== undefined) {
      parent.text += m[1];
    } else if (m[6] !== undefined) {
      parent.text += decodeXmlEntities(m[6]);
    } else if (m[2]) {
      // Balise fermante </tag>
      const closeTag = m[3]!;
      if (stack.length <= 1 || parent.tag !== closeTag) {
        throw new Error(`XML mal formé : balise fermante </${closeTag}> inattendue.`);
      }
      stack.pop();
    } else if (m[3]) {
      const node: SimpleXmlNode = { tag: m[3], text: "", children: [] };
      parent.children.push(node);
      if (!m[5]) {
        stack.push(node);
      }
    }
  }

  if (stack.length !== 1 || root.children.length === 0) {
    throw new Error("XML incomplet ou tronqué.");
  }
  return root.children[0]!;
}

function child(node: SimpleXmlNode, tag: string): SimpleXmlNode | undefined {
  return node.children.find((c) => c.tag.toLowerCase() === tag.toLowerCase());
}

function children(node: SimpleXmlNode, tag: string): SimpleXmlNode[] {
  return node.children.filter((c) => c.tag.toLowerCase() === tag.toLowerCase());
}

function childText(node: SimpleXmlNode, tag: string): string {
  return (child(node, tag)?.text ?? "").trim();
}

function hasFlag(node: SimpleXmlNode, tag: string): boolean {
  const c = child(node, tag);
  if (!c) return false;
  const v = c.text.trim().toLowerCase();
  return v === "" || v === "1" || v === "yes" || v === "true" || v === "on" || v === "enable";
}

function setEntry(sec: IniSection, key: string, value: string) {
  const nk = normalizeSambaKey(key);
  const existing = sec.entries.find((e) => normalizeSambaKey(e.key) === nk);
  if (existing) existing.value = value;
  else sec.entries.push({ key, value });
}

function addVfs(sec: IniSection, modules: string[]) {
  const existing = sec.entries.find((e) => normalizeSambaKey(e.key) === "vfsobjects");
  const list = (existing?.value ?? "").split(/[\s,]+/).filter(Boolean);
  for (const mod of modules) {
    if (!list.includes(mod)) list.push(mod);
  }
  if (list.length) setEntry(sec, "vfs objects", list.join(" "));
}

function remapPath(rawPath: string, opts: XigmaNasImportOptions): { path: string; changed: boolean } {
  const p = rawPath.trim();
  const strip = opts.stripPathPrefix.trim().replace(/\/+$/, "");
  if (!strip) return { path: p, changed: false };
  if (p === strip || p.startsWith(strip + "/")) {
    const rest = p.slice(strip.length);
    const rep = opts.replacePathPrefix.trim().replace(/\/+$/, "");
    const next = (rep + rest) || "/";
    return { path: next, changed: next !== p };
  }
  return { path: p, changed: false };
}

function applyAuxParams(
  node: SimpleXmlNode,
  sec: IniSection,
  sectionName: string,
  report: XigmaNasReportLine[],
  opts: XigmaNasImportOptions
): number {
  let count = 0;
  for (const aux of children(node, "auxparam")) {
    for (const rawLine of aux.text.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#") || line.startsWith(";")) continue;
      const eq = line.indexOf("=");
      if (eq <= 0) {
        report.push({
          section: sectionName,
          tag: "auxparam",
          value: line,
          level: "warning",
          note: "Ligne <auxparam> sans « = » ignorée.",
        });
        continue;
      }
      const key = line.slice(0, eq).trim();
      let value = line.slice(eq + 1).trim();
      if (normalizeSambaKey(key) === "vfsobjects") {
        const rawMods = value.split(/[\s,]+/).filter(Boolean);
        const adapted = opts.adaptFreeBsdToLinux
          ? rawMods.map((m) => (m.toLowerCase() === "zfsacl" ? "acl_xattr" : m))
          : rawMods;
        const hadZfsAcl = opts.adaptFreeBsdToLinux && rawMods.some((m) => m.toLowerCase() === "zfsacl");
        addVfs(sec, adapted);
        report.push({
          section: sectionName,
          tag: "auxparam",
          value: `${key} = ${value}`,
          mapped: `vfs objects += ${[...new Set(adapted)].join(" ")}`,
          level: hadZfsAcl ? "converted" : "info",
          note: hadZfsAcl
            ? "vfs_zfsacl (FreeBSD) remplacé par acl_xattr et fusionné dans vfs objects."
            : "Modules VFS <auxparam> fusionnés dans vfs objects.",
        });
        count++;
        continue;
      }
      const danger = dangerousReason(key, value);
      report.push({
        section: sectionName,
        tag: "auxparam",
        value: `${key} = ${value}`,
        mapped: `${key} = ${value}`,
        level: danger ? "danger" : "info",
        note: danger
          ? `DANGER : cette directive ${danger}, en root. Vérifiez-la avant d'importer.`
          : "Directive personnalisée <auxparam> importée.",
      });
      setEntry(sec, key, value);
      count++;
    }
  }
  return count;
}

/**
 * Parse un fichier XML de sauvegarde XigmaNAS / NAS4Free et génère un smb.conf Samba
 * prêt à importer dans le registre Samba (`net conf import`) ou à convertir vers ksmbd.
 */
export function importXigmaNasXml(
  xmlText: string,
  opts: XigmaNasImportOptions = defaultXigmaNasImportOptions()
): XigmaNasImportResult {
  const root = parseSimpleXml(xmlText);
  const rootTag = root.tag.toLowerCase();
  if (!["xigmanas", "nas4free", "freenas"].includes(rootTag)) {
    throw new Error(
      `Balise racine inattendue <${root.tag}> : un backup XML XigmaNAS commence par <xigmanas> ou <nas4free>.`
    );
  }

  const samba = child(root, "samba");
  if (!samba) {
    throw new Error("Aucune section <samba> trouvée dans cette sauvegarde XigmaNAS.");
  }

  const report: XigmaNasReportLine[] = [];
  const warnings: string[] = [];
  const globalSec: IniSection = { name: "global", entries: [], flavor: "samba" };
  const sections: IniSection[] = [globalSec];
  let auxParamCount = 0;

  // 1) Paramètres globaux <samba>
  const simpleGlobalMap: [string, string][] = [
    ["workgroup", "workgroup"],
    ["netbiosname", "netbios name"],
    ["serverdesc", "server string"],
    ["security", "security"],
    ["maxprotocol", "server max protocol"],
    ["minprotocol", "server min protocol"],
    ["clientmaxprotocol", "client max protocol"],
    ["clientminprotocol", "client min protocol"],
    ["serversigning", "server signing"],
    ["serversmbencrypt", "server smb encrypt"],
    ["clientsmbencrypt", "client smb encrypt"],
    ["maptoguest", "map to guest"],
    ["localmaster", "local master"],
    ["timesrv", "time server"],
    ["doscharset", "dos charset"],
    ["unixcharset", "unix charset"],
    ["loglevel", "log level"],
    ["createmask", "create mask"],
    ["directorymask", "directory mask"],
    ["forceuser", "force user"],
    ["forcegroup", "force group"],
  ];

  for (const [xmlTag, smbKey] of simpleGlobalMap) {
    const val = childText(samba, xmlTag);
    if (!val) continue;
    setEntry(globalSec, smbKey, val);
    report.push({ section: "global", tag: xmlTag, value: val, mapped: `${smbKey} = ${val}`, level: "info", note: "Importé." });
  }

  // guestaccount (FreeBSD met souvent "ftp" par défaut)
  const guestAcc = childText(samba, "guestaccount");
  if (guestAcc) {
    if (opts.adaptFreeBsdToLinux && guestAcc.toLowerCase() === "ftp") {
      setEntry(globalSec, "guest account", "nobody");
      report.push({
        section: "global",
        tag: "guestaccount",
        value: guestAcc,
        mapped: "guest account = nobody",
        level: "converted",
        note: "Compte invité FreeBSD « ftp » adapté en « nobody » pour Debian Linux.",
      });
    } else {
      setEntry(globalSec, "guest account", guestAcc);
      report.push({ section: "global", tag: "guestaccount", value: guestAcc, mapped: `guest account = ${guestAcc}`, level: "info", note: "Importé." });
    }
  }

  // Interface réseau (ex. FreeBSD ix0 / ql0 → avertissement sur Linux)
  const iface = childText(samba, "if");
  if (iface && iface.toLowerCase() !== "all") {
    warnings.push(`Interface XigmaNAS <if>${iface}</if> ignorée : les noms d'interfaces FreeBSD diffèrent sous Linux (ex. enp1s0).`);
    report.push({
      section: "global",
      tag: "if",
      value: iface,
      level: "dropped",
      note: "Nom d'interface FreeBSD non transposable tel quel sous Linux.",
    });
  }

  // Attributs DOS / EA
  if (hasFlag(samba, "easupport")) {
    setEntry(globalSec, "ea support", "yes");
    report.push({ section: "global", tag: "easupport", mapped: "ea support = yes", level: "info", note: "Attributs étendus activés." });
  }
  if (hasFlag(samba, "storedosattributes")) {
    setEntry(globalSec, "store dos attributes", "yes");
    report.push({ section: "global", tag: "storedosattributes", mapped: "store dos attributes = yes", level: "info", note: "Attributs DOS en xattr." });
  }
  if (hasFlag(samba, "mapdosattributes")) {
    setEntry(globalSec, "store dos attributes", "yes");
    setEntry(globalSec, "map archive", "no");
    setEntry(globalSec, "map hidden", "no");
    setEntry(globalSec, "map system", "no");
    report.push({
      section: "global",
      tag: "mapdosattributes",
      mapped: "store dos attributes = yes (map archive/hidden/system = no)",
      level: "info",
      note: "Gestion moderne des attributs DOS via xattrs.",
    });
  }

  // AIO (asynchrone XigmaNAS)
  const aioEnabled = hasFlag(samba, "aio");
  const aiorsize = childText(samba, "aiorsize");
  const aiowsize = childText(samba, "aiowsize");
  const aiowbehind = childText(samba, "aiowbehind");
  if (aioEnabled || aiorsize || aiowsize) {
    if (aiorsize) {
      setEntry(globalSec, "aio read size", aiorsize);
      report.push({ section: "global", tag: "aiorsize", value: aiorsize, mapped: `aio read size = ${aiorsize}`, level: "info", note: "Lecture asynchrone AIO." });
    }
    if (aiowsize) {
      setEntry(globalSec, "aio write size", aiowsize);
      report.push({ section: "global", tag: "aiowsize", value: aiowsize, mapped: `aio write size = ${aiowsize}`, level: "info", note: "Écriture asynchrone AIO." });
    }
    if (aiowbehind) {
      setEntry(globalSec, "aio write behind", aiowbehind);
      report.push({ section: "global", tag: "aiowbehind", value: aiowbehind, mapped: `aio write behind = ${aiowbehind}`, level: "info", note: "Write-behind AIO." });
    }
  }

  // Tampons socket sndbuf/rcvbuf
  const sndbuf = childText(samba, "sndbuf");
  const rcvbuf = childText(samba, "rcvbuf");
  if ((sndbuf || rcvbuf) && opts.keepSocketBuffers) {
    const parts = ["TCP_NODELAY"];
    if (sndbuf) parts.push(`SO_SNDBUF=${sndbuf}`);
    if (rcvbuf) parts.push(`SO_RCVBUF=${rcvbuf}`);
    setEntry(globalSec, "socket options", parts.join(" "));
    report.push({
      section: "global",
      tag: "sndbuf/rcvbuf",
      value: `${sndbuf}/${rcvbuf}`,
      mapped: `socket options = ${parts.join(" ")}`,
      level: "converted",
      note: "Tampons TCP conservés à la demande.",
    });
  } else if (sndbuf || rcvbuf) {
    report.push({
      section: "global",
      tag: "sndbuf/rcvbuf",
      value: `${sndbuf}/${rcvbuf}`,
      level: "dropped",
      note: "Tampons fixes FreeBSD omis pour laisser l'auto-tuning TCP Linux (meilleur débit en 10G/25G).",
    });
  }

  // Directives libres <auxparam> globales (lues EN DERNIER pour préserver les surcharges exactes de l'utilisateur)
  auxParamCount += applyAuxParams(samba, globalSec, "global", report, opts);

  // 2) Partages <samba><share>
  const xmlShares = children(samba, "share");
  for (const sh of xmlShares) {
    const name = childText(sh, "name");
    if (!name) continue;
    const nameErr = sambaShareNameError(name, sections.map((x) => x.name));
    if (nameErr) {
      report.push({ section: name, tag: "name", value: name, level: "dropped", note: `Partage ignoré : nom invalide (${nameErr}).` });
      continue;
    }
    const sec: IniSection = { name, entries: [], flavor: "samba" };
    sections.push(sec);

    const comment = childText(sh, "comment");
    if (comment) setEntry(sec, "comment", comment);

    const rawPath = childText(sh, "path");
    if (rawPath) {
      const remapped = remapPath(rawPath, opts);
      setEntry(sec, "path", remapped.path);
      if (remapped.changed) {
        report.push({
          section: name,
          tag: "path",
          value: rawPath,
          mapped: `path = ${remapped.path}`,
          level: "converted",
          note: "Préfixe de montage FreeBSD adapté pour Linux.",
        });
      }
    }

    setEntry(sec, "read only", hasFlag(sh, "readonly") ? "yes" : "no");
    setEntry(sec, "browseable", hasFlag(sh, "browseable") ? "yes" : "no");
    setEntry(sec, "guest ok", hasFlag(sh, "guest") ? "yes" : "no");
    if (hasFlag(sh, "inheritpermissions")) setEntry(sec, "inherit permissions", "yes");
    if (hasFlag(sh, "inheritacls")) setEntry(sec, "inherit acls", "yes");
    if (hasFlag(sh, "hidedotfiles")) setEntry(sec, "hide dot files", "yes");

    const ha = childText(sh, "hostsallow");
    if (ha) setEntry(sec, "hosts allow", ha);
    const hd = childText(sh, "hostsdeny");
    if (hd) setEntry(sec, "hosts deny", hd);
    const cm = childText(sh, "createmask");
    if (cm) setEntry(sec, "create mask", cm);
    const dm = childText(sh, "directorymask");
    if (dm) setEntry(sec, "directory mask", dm);
    const fu = childText(sh, "forceuser");
    if (fu) setEntry(sec, "force user", fu);
    const fg = childText(sh, "forcegroup");
    if (fg) setEntry(sec, "force group", fg);

    if (hasFlag(sh, "storealternatedatastreams")) {
      addVfs(sec, ["streams_xattr"]);
      report.push({ section: name, tag: "storealternatedatastreams", mapped: "vfs objects += streams_xattr", level: "info", note: "Flux de données alternatifs (ADS) en xattrs." });
    }
    if (hasFlag(sh, "storentfsacls")) {
      addVfs(sec, ["acl_xattr"]);
      setEntry(sec, "map acl inherit", "yes");
      report.push({ section: name, tag: "storentfsacls", mapped: "vfs objects += acl_xattr, map acl inherit = yes", level: "info", note: "ACL NTFS stockées dans security.NTACL." });
    }
    if (hasFlag(sh, "shadowcopy")) {
      addVfs(sec, ["shadow_copy2"]);
      setEntry(sec, "shadow:snapdir", ".zfs/snapshot");
      setEntry(sec, "shadow:sort", "desc");
      setEntry(sec, "shadow:localtime", "yes");
      const fmt = childText(sh, "shadowformat");
      if (fmt) setEntry(sec, "shadow:format", fmt);
      report.push({ section: name, tag: "shadowcopy", mapped: "vfs_shadow_copy2 (.zfs/snapshot)", level: "info", note: "Snapshots ZFS exposés." });
    }
    if (hasFlag(sh, "recyclebin")) {
      addVfs(sec, ["recycle"]);
      setEntry(sec, "recycle:repository", ".recycle/%U");
      setEntry(sec, "recycle:keeptree", "yes");
      setEntry(sec, "recycle:versions", "yes");
      report.push({ section: name, tag: "recyclebin", mapped: "vfs_recycle", level: "info", note: "Corbeille réseau activée." });
    }
    if (hasFlag(sh, "zfsacl")) {
      if (opts.adaptFreeBsdToLinux) {
        addVfs(sec, ["acl_xattr"]);
        setEntry(sec, "map acl inherit", "yes");
        report.push({
          section: name,
          tag: "zfsacl",
          mapped: "vfs objects += acl_xattr, map acl inherit = yes",
          level: "converted",
          note: "zfsacl (FreeBSD NFSv4 ACL) converti en acl_xattr pour OpenZFS Linux.",
        });
      } else {
        addVfs(sec, ["zfsacl"]);
      }
    }
    if (hasFlag(sh, "fruit") || hasFlag(sh, "afpcompat")) {
      addVfs(sec, ["catia", "fruit", "streams_xattr"]);
      setEntry(sec, "fruit:metadata", "stream");
      setEntry(sec, "fruit:encoding", "native");
      report.push({ section: name, tag: "fruit", mapped: "vfs catia fruit streams_xattr", level: "info", note: "Compatibilité macOS importée." });
    }

    // Balises vfs_fruit_* explicites de XigmaNAS 13/14 (version 53+)
    const fruitTags: [string, string][] = [
      ["vfs_fruit_resource", "fruit:resource"],
      ["vfs_fruit_metadata", "fruit:metadata"],
      ["vfs_fruit_locking", "fruit:locking"],
      ["vfs_fruit_encoding", "fruit:encoding"],
      ["vfs_fruit_time_machine", "fruit:time machine"],
    ];
    let hasFruitTag = false;
    for (const [ftag, fkey] of fruitTags) {
      const fval = childText(sh, ftag);
      if (!fval) continue;
      if (ftag === "vfs_fruit_time_machine") {
        const lower = fval.toLowerCase();
        if (lower === "no" || lower === "0" || lower === "false") continue;
        setEntry(sec, fkey, lower === "1" || lower === "true" || lower === "yes" ? "yes" : fval);
      } else {
        setEntry(sec, fkey, fval);
      }
      hasFruitTag = true;
    }
    if (hasFruitTag) {
      addVfs(sec, ["fruit", "streams_xattr"]);
      report.push({ section: name, tag: "vfs_fruit_*", mapped: "options fruit:* + vfs_fruit", level: "info", note: "Réglages vfs_fruit XigmaNAS importés." });
    }

    auxParamCount += applyAuxParams(sh, sec, name, report, opts);
  }

  if (xmlShares.length === 0) {
    warnings.push("Aucun partage <share> trouvé dans <samba> : seuls les paramètres [global] ont été importés.");
  }

  const doc: IniDocument = { flavor: "samba", sections };
  const text = serializeIni(doc, [
    "Configuration Samba importée depuis une sauvegarde XML XigmaNAS par cockpit-file-sharing",
  ]);
  return {
    doc,
    text,
    report,
    shareCount: sections.length - 1,
    auxParamCount,
    warnings,
    dangerousDirectives: findDangerousDirectives(text),
  };
}
