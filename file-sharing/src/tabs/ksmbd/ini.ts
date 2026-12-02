/**
 * Lecture / écriture des fichiers de configuration smb.conf et ksmbd.conf.
 *
 * Deux « saveurs », car Samba et ksmbd-tools ne lisent pas le même fichier
 * de la même façon :
 *
 * | | samba | ksmbd (config_parser.c) |
 * |---|---|---|
 * | comparaison des clés | casse, espaces et « _ » ignorés | casse ignorée seulement |
 * | doublons | la dernière occurrence gagne | la première gagne |
 * | continuation « \ » | oui | non |
 * | « ; » ou « # » dans une valeur | gardés | la valeur s'arrête là |
 * | valeur vide | définit la clé à vide | clé ignorée |
 * | ligne sans « = » ou clé hors section | ignorée | fichier rejeté (erreur) |
 * | « \r » (fichier CRLF), caractère de contrôle | ignoré | fichier rejeté (erreur) |
 * | espaces en fin de valeur | retirés | gardés |
 */
import { normalizeKey } from "./ksmbd-params";

export type IniFlavor = "samba" | "ksmbd";

export interface IniEntry {
  key: string;
  value: string;
}

export interface IniSection {
  name: string;
  entries: IniEntry[];
  /** règle de comparaison des clés ; « samba » par défaut */
  flavor?: IniFlavor;
}

export interface IniError {
  line: number;
  text: string;
  reason: string;
}

export interface IniDocument {
  sections: IniSection[];
  flavor?: IniFlavor;
  /** lignes que ksmbd-tools rejetterait (saveur ksmbd seulement) */
  errors?: IniError[];
  /** valeurs tronquées par ksmbd-tools au premier « ; » ou « # » */
  truncated?: { section: string; key: string; raw: string; value: string }[];
  /** lignes acceptées par ksmbd-tools mais lues autrement qu'affiché (saveur ksmbd seulement) */
  warnings?: IniError[];
}

/** Normalisation de clé selon la saveur. */
export function keyNorm(key: string, flavor: IniFlavor = "samba"): string {
  return flavor === "ksmbd" ? key.trim().toLowerCase() : normalizeKey(key);
}

/** Espaces que ksmbd-tools retire (cp_ltrim / cp_rtrim) : espace et tabulation seulement. */
const ltrimST = (s: string) => s.replace(/^[ \t]+/, "");
const rtrimST = (s: string) => s.replace(/[ \t]+$/, "");
/** cp_printable() : >= 0x20 sauf DEL, ou tabulation (les octets UTF-8 > 0x7f sont acceptés). */
// eslint-disable-next-line no-control-regex
const KSMBD_NON_PRINTABLE = /[\x00-\x08\x0a-\x1f\x7f]/;
/** Clés dont ksmbd-tools garderait des espaces finaux (chemin, compte) : la valeur ne désignerait plus rien. */
const KSMBD_TRAILING_SPACE_KEYS = new Set(["path", "root directory", "force user", "force group", "guest account"]);

function describeNonPrintable(s: string): string {
  const c = KSMBD_NON_PRINTABLE.exec(s)?.[0];
  if (c === "\r") return "fin de ligne Windows (CR) : ksmbd-tools rejette tout le fichier";
  return `caractère non imprimable ${JSON.stringify(c)} : ksmbd-tools rejette tout le fichier`;
}

/**
 * Lecture exacte de ksmbd-tools (tools/config_parser.c, process_smbconf_entry) :
 *  - lignes découpées sur « \n » seulement : un « \r » (fichier CRLF) est un caractère
 *    non imprimable, la ligne et donc tout le fichier sont rejetés ;
 *  - seuls l'espace et la tabulation sont retirés en tête de ligne et autour de la clé ;
 *  - « [nom] » n'est une section que si le nom (non vide, < 64 octets, imprimable, sans
 *    « [ » ni « ] ») est suivi seulement d'espaces ou d'un commentaire ; le nom n'est pas
 *    rogné (« [ data ] » est le partage « data » entouré d'espaces) ; sinon la ligne est
 *    lue comme « clé = valeur » ;
 *  - la clé ne peut contenir ni « ; », ni « # », ni caractère de contrôle ;
 *  - la valeur s'arrête au premier « ; » ou « # » ; les espaces finaux qui précèdent sont
 *    GARDÉS par ksmbd-tools (« path = /tank/a ; x » vaut « /tank/a ») : ils sont retirés
 *    ici pour l'affichage et signalés dans warnings pour les chemins et comptes.
 */
function parseKsmbd(text: string): IniDocument {
  const doc: IniDocument = { sections: [], flavor: "ksmbd", errors: [], truncated: [], warnings: [] };
  let current: IniSection | null = null;
  text.split("\n").forEach((raw, idx) => {
    const lineNo = idx + 1;
    const entry = ltrimST(raw);
    if (entry === "" || entry[0] === ";" || entry[0] === "#") return;
    const shown = rtrimST(entry.replace(/\r$/, ""));
    if (entry[0] === "[") {
      const close = entry.indexOf("]");
      if (close > 1) {
        const name = entry.slice(1, close);
        const rest = ltrimST(entry.slice(close + 1));
        const nameOk =
          new TextEncoder().encode(name).length <= KSMBD_MAX_SHARE_NAME_BYTES && !KSMBD_NON_PRINTABLE.test(name) && !name.includes("[");
        if (nameOk && (rest === "" || rest[0] === ";" || rest[0] === "#")) {
          current = findSection(doc, name) ?? { name, entries: [], flavor: "ksmbd" };
          if (!doc.sections.includes(current)) doc.sections.push(current);
          return;
        }
      }
      // pas une section pour ksmbd-tools : il essaie « clé = valeur » ; sans « = », c'est une erreur
      if (!entry.includes("=")) {
        const reason = KSMBD_NON_PRINTABLE.test(entry)
          ? describeNonPrintable(entry)
          : "section invalide (nom vide, > 63 octets, « [ » ou texte après « ] ») : ksmbd-tools rejette tout le fichier";
        doc.errors!.push({ line: lineNo, text: shown, reason });
        return;
      }
    }
    const eq = entry.indexOf("=");
    if (eq < 0) {
      doc.errors!.push({ line: lineNo, text: shown, reason: "ligne sans « = » : ksmbd-tools rejette tout le fichier" });
      return;
    }
    if (eq === 0) {
      doc.errors!.push({ line: lineNo, text: shown, reason: "clé vide : ksmbd-tools rejette tout le fichier" });
      return;
    }
    const keyPart = entry.slice(0, eq);
    if (/[;#]/.test(keyPart) || KSMBD_NON_PRINTABLE.test(keyPart)) {
      const reason = KSMBD_NON_PRINTABLE.test(keyPart) ? describeNonPrintable(keyPart) : "« ; » ou « # » dans la clé : ksmbd-tools rejette tout le fichier";
      doc.errors!.push({ line: lineNo, text: shown, reason });
      return;
    }
    if (!current) {
      doc.errors!.push({ line: lineNo, text: shown, reason: "paramètre avant toute section : rejeté par ksmbd-tools" });
      return;
    }
    const key = rtrimST(keyPart);
    const after = ltrimST(entry.slice(eq + 1));
    const cut = after.search(/[;#]/);
    const ksmbdValue = cut >= 0 ? after.slice(0, cut) : after;
    if (KSMBD_NON_PRINTABLE.test(ksmbdValue)) {
      doc.errors!.push({ line: lineNo, text: shown, reason: describeNonPrintable(ksmbdValue) });
      return;
    }
    const value = rtrimST(ksmbdValue);
    if (cut >= 0 && value) doc.truncated!.push({ section: current.name, key, raw: rtrimST(after.replace(/\r$/, "")), value });
    // valeur vide : ksmbd-tools n'enregistre pas la clé ; première occurrence gagnante
    if (value === "" || getValue(current, key) !== undefined) return;
    if (ksmbdValue !== value && KSMBD_TRAILING_SPACE_KEYS.has(keyNorm(key, "ksmbd"))) {
      doc.warnings!.push({
        line: lineNo,
        text: shown,
        reason: `ksmbd-tools garde les espaces avant ${cut >= 0 ? "le commentaire" : "la fin de ligne"} : il lit « ${ksmbdValue} », qui ne correspond à aucun ${keyNorm(key, "ksmbd") === "path" || keyNorm(key, "ksmbd") === "root directory" ? "dossier" : "compte"} (affiché et réenregistré sans ces espaces)`,
      });
    }
    setValue(current, key, value);
  });
  return doc;
}

export function parseIni(text: string, flavor: IniFlavor = "samba"): IniDocument {
  if (flavor === "ksmbd") return parseKsmbd(text);
  // Samba (lib/util/params.c) : continuation « \ », clé hors section rangée en [global], dernière occurrence gagnante
  const doc: IniDocument = { sections: [], flavor, errors: [], truncated: [] };
  let current: IniSection | null = null;
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  let pending = "";
  lines.forEach((raw) => {
    let line = pending + raw;
    pending = "";
    if (/\\\s*$/.test(line) && !/^\s*[;#]/.test(line)) {
      pending = line.replace(/\\\s*$/, " ");
      return;
    }
    line = line.trim();
    if (!line || line.startsWith(";") || line.startsWith("#")) return;
    const sec = /^\[([^\]]+)\]/.exec(line);
    if (sec) {
      const name = sec[1]!.trim();
      current = findSection(doc, name) ?? { name, entries: [], flavor };
      if (!doc.sections.includes(current)) doc.sections.push(current);
      return;
    }
    const eq = line.indexOf("=");
    if (eq < 0) return;
    const key = line.slice(0, eq).trim();
    const value = line.slice(eq + 1).trim();
    if (!current) {
      current = findSection(doc, "global") ?? { name: "global", entries: [], flavor };
      if (!doc.sections.includes(current)) doc.sections.push(current);
    }
    setValue(current, key, value);
  });
  return doc;
}

export function findSection(doc: IniDocument, name: string): IniSection | undefined {
  const n = name.toLowerCase();
  return doc.sections.find((s) => s.name.toLowerCase() === n);
}

export function getValue(section: IniSection | undefined, key: string): string | undefined {
  if (!section) return undefined;
  const n = keyNorm(key, section.flavor);
  for (let i = section.entries.length - 1; i >= 0; i--) {
    const e = section.entries[i]!;
    if (keyNorm(e.key, section.flavor) === n) return e.value;
  }
  return undefined;
}

/** Remplace (ou ajoute) une clé ; une seule occurrence est conservée. */
export function setValue(section: IniSection, key: string, value: string): void {
  const n = keyNorm(key, section.flavor);
  const idx = section.entries.findIndex((e) => keyNorm(e.key, section.flavor) === n);
  if (idx >= 0) {
    section.entries[idx] = { key, value };
    section.entries = section.entries.filter((e, i) => i === idx || keyNorm(e.key, section.flavor) !== n);
  } else {
    section.entries.push({ key, value });
  }
}

export function deleteValue(section: IniSection, key: string): void {
  const n = keyNorm(key, section.flavor);
  section.entries = section.entries.filter((e) => keyNorm(e.key, section.flavor) !== n);
}

/** ksmbd-tools : nom de partage dans un champ de 64 octets, NUL compris (KSMBD_REQ_MAX_SHARE_NAME). */
export const KSMBD_MAX_SHARE_NAME_BYTES = 63;
/** Sections que ksmbd traite à part : on ne crée pas de partage sous ces noms. */
export const RESERVED_SHARE_NAMES = ["global", "ipc$"];

/**
 * Raison pour laquelle un nom de partage est refusé, ou undefined s'il est valide :
 * vide, réservé, déjà pris (casse ignorée, comme ksmbd), trop long, ou contenant
 * un caractère qui casserait le fichier ([ ] ; # = saut de ligne…) ou interdit
 * dans un nom de partage SMB (\ / : * ? " < > |).
 */
export function shareNameError(name: string, existing: string[] = []): string | undefined {
  if (!name.trim()) return "nom vide";
  if (name !== name.trim()) return "pas d'espace au début ni à la fin";
  const low = name.toLowerCase();
  if (RESERVED_SHARE_NAMES.includes(low)) return `« ${name} » est réservé par ksmbd`;
  if (existing.some((e) => e.toLowerCase() === low)) return `le partage « ${name} » existe déjà (casse ignorée)`;
  if (new TextEncoder().encode(name).length > KSMBD_MAX_SHARE_NAME_BYTES) return `trop long (${KSMBD_MAX_SHARE_NAME_BYTES} octets au plus)`;
  // eslint-disable-next-line no-control-regex
  const bad = /[\x00-\x1f\x7f[\];#=\\/:*?"<>|]/.exec(name);
  if (bad) return `caractère interdit : ${JSON.stringify(bad[0])}`;
  return undefined;
}

/** Une seule ligne : un saut de ligne dans un nom, une clé ou une valeur injecterait une directive ou une section. */
function oneLine(s: string): string {
  return s.replace(/[\r\n]+/g, " ");
}

/**
 * Samba (lib/util/params.c, Continuation()) joint la ligne suivante dès qu'une
 * ligne se termine par « \ », même suivi d'espaces : une valeur finissant par
 * « \ » avalerait la directive suivante (ex. « valid users », qui disparaîtrait
 * et ouvrirait le partage à tous). Une telle valeur n'est pas représentable dans
 * smb.conf : on retire ces « \ » finaux. ksmbd-tools n'a pas de continuation.
 */
function noContinuation(value: string, flavor: IniFlavor): string {
  return flavor === "samba" ? value.replace(/[\\\s]+$/, (m) => (m.includes("\\") ? "" : m)) : value;
}

export function serializeIni(doc: IniDocument, header: string[] = []): string {
  const out: string[] = header.map((h) => `; ${oneLine(h)}`.trimEnd());
  if (out.length) out.push("");
  for (const s of doc.sections) {
    const flavor = s.flavor ?? doc.flavor ?? "samba";
    out.push(`[${oneLine(s.name)}]`);
    for (const e of s.entries) out.push(`\t${oneLine(e.key)} = ${noContinuation(oneLine(e.value), flavor)}`);
    out.push("");
  }
  return out.join("\n");
}

export interface IniWriteIssue {
  section: string;
  key?: string;
  reason: string;
}

/**
 * Ce que ksmbd-tools lirait autrement que ce qui est affiché dans l'éditeur, ou
 * refuserait : à vérifier avant d'écrire ksmbd.conf depuis l'éditeur par
 * paramètres. Une valeur coupée au « ; » / « # » peut changer le sens d'une
 * directive (« path = /tank/a#b » partagerait /tank/a), un caractère de contrôle
 * fait rejeter la ligne, un « = » ou un « [ » en tête de clé fausse la lecture,
 * et deux sections de même nom (casse ignorée) sont fusionnées.
 */
export function ksmbdWriteIssues(doc: IniDocument): IniWriteIssue[] {
  const issues: IniWriteIssue[] = [];
  const seen = new Set<string>();
  // eslint-disable-next-line no-control-regex
  const ctl = /[\x00-\x08\x0a-\x1f\x7f]/;
  for (const s of doc.sections) {
    const low = s.name.toLowerCase();
    if (!s.name.trim()) issues.push({ section: s.name, reason: "nom de section vide" });
    else if (/[[\]]/.test(s.name) || ctl.test(s.name)) issues.push({ section: s.name, reason: "nom de section avec « [ », « ] » ou caractère de contrôle" });
    else if (new TextEncoder().encode(s.name).length > KSMBD_MAX_SHARE_NAME_BYTES && low !== "global")
      issues.push({ section: s.name, reason: `nom de partage trop long (${KSMBD_MAX_SHARE_NAME_BYTES} octets au plus)` });
    if (seen.has(low)) issues.push({ section: s.name, reason: "section en double (casse ignorée) : ksmbd-tools les fusionne" });
    seen.add(low);
    if (!RESERVED_SHARE_NAMES.includes(low) && !(getValue(s, "path") ?? "").trim())
      issues.push({ section: s.name, key: "path", reason: "partage sans path : ksmbd-tools ignore une valeur vide, le partage serait inaccessible" });
    for (const e of s.entries) {
      const k = e.key.trim();
      // ksmbd-tools refuse « ; » / « # » n'importe où dans la clé ; « [ » en tête la ferait prendre pour une section
      if (!k || k.includes("=") || k.startsWith("[") || /[;#]/.test(k) || ctl.test(k) || k.includes("\t"))
        issues.push({ section: s.name, key: e.key, reason: "clé vide ou avec « = », « [ », « ; », « # », tabulation ou caractère de contrôle" });
      if (ctl.test(e.value)) issues.push({ section: s.name, key: e.key, reason: "caractère de contrôle dans la valeur" });
      else if (KSMBD_TRAILING_SPACE_KEYS.has(keyNorm(e.key, "ksmbd")) && /[ \t]$/.test(e.value))
        issues.push({ section: s.name, key: e.key, reason: `espace en fin de valeur : ksmbd-tools le garde (« ${e.value} » ne désignerait rien)` });
      else if (/[;#]/.test(e.value))
        issues.push({ section: s.name, key: e.key, reason: `« ; » ou « # » dans la valeur : ksmbd-tools la couperait en « ${e.value.slice(0, e.value.search(/[;#]/)).trim()} »` });
    }
  }
  return issues;
}

export function cloneDoc(doc: IniDocument): IniDocument {
  return {
    flavor: doc.flavor,
    sections: doc.sections.map((s) => ({ name: s.name, flavor: s.flavor, entries: s.entries.map((e) => ({ ...e })) })),
  };
}
