<script setup lang="ts">
import { describeDangerous } from "@/common/smb-safety";
/**
 * Import d'une sauvegarde XigmaNAS / NAS4Free (XML non compressé, non chiffré)
 * directement dans la configuration Samba (registre net conf).
 */
import { reactive, ref } from "vue";
import { Upload } from "@45drives/houston-common-lib";
import { CardContainer, assertConfirm, pushNotification, Notification } from "@45drives/houston-common-ui";
import {
  defaultXigmaNasImportOptions,
  importXigmaNasXml,
  type XigmaNasImportResult,
} from "../xigmanas-import";

const emit = defineEmits<{
  (e: "importSmbConf", text: string): void;
}>();

const opts = reactive(defaultXigmaNasImportOptions());
const xmlText = ref("");
const fileName = ref("");
const result = ref<XigmaNasImportResult | null>(null);
const error = ref("");
const busy = ref(false);

async function pickXmlFile() {
  error.value = "";
  const r = await Upload.text(".xml");
  r.map((content) => {
    xmlText.value = content;
    fileName.value = "config-xigmanas.xml";
    analyse();
  }).mapErr((e) => {
    error.value = e?.message ?? String(e);
  });
}

function analyse() {
  error.value = "";
  result.value = null;
  if (!xmlText.value.trim()) {
    error.value = "Chargez un fichier .xml XigmaNAS ou collez son contenu ci-dessous.";
    return;
  }
  try {
    result.value = importXigmaNasXml(xmlText.value, { ...opts });
  } catch (e: any) {
    error.value = e?.message ?? String(e);
  }
}

async function applyToSamba() {
  if (!result.value) return;
  const conf = await assertConfirm({
    header: "Importer la configuration XigmaNAS dans Samba ?",
    body:
      `Cette action va importer [global] et ${result.value.shareCount} partage(s) (${result.value.auxParamCount} directive(s) <auxparam>) dans le registre Samba (net conf).\n` +
      "Les sections existantes portant le même nom seront remplacées.",
    dangerous: true,
  });
  if (conf.isErr()) return;
  // Directives qui exécutent des commandes en root : seconde confirmation qui les nomme toutes
  const danger = result.value.dangerousDirectives;
  if (danger.length) {
    const conf2 = await assertConfirm({
      header: `ATTENTION : ${danger.length} directive(s) exécutent des commandes en root`,
      body:
        "Ces directives lancent des programmes sur le NAS, avec les droits root. Importez-les seulement si vous les reconnaissez :\n\n" +
        describeDangerous(danger),
      dangerous: true,
    });
    if (conf2.isErr()) return;
  }
  emit("importSmbConf", result.value.text);
}

function downloadSmbConf() {
  if (!result.value) return;
  const blob = new Blob([result.value.text], { type: "text/plain" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "smb-from-xigmanas.conf";
  a.click();
  URL.revokeObjectURL(a.href);
  pushNotification(new Notification("Aperçu téléchargé", "smb-from-xigmanas.conf", "info", 4000));
}

const levelClass: Record<string, string> = {
  info: "text-muted",
  converted: "text-warning",
  warning: "text-warning",
  dropped: "text-danger",
  danger: "text-danger font-bold",
};
</script>

<template>
  <CardContainer>
    <template #header>Importer depuis une sauvegarde XigmaNAS (XML non chiffré)</template>
    <div class="space-y-3 text-sm">
      <div class="text-muted">
        Chargez un fichier <span class="font-mono">config-*.xml</span> exporté depuis XigmaNAS (non compressé, non chiffré) pour récupérer vos paramètres globaux, vos partages et toutes vos directives <span class="font-mono">&lt;auxparam&gt;</span> de performance.
      </div>

      <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
        <div>
          <label class="block text-xs text-muted">Préfixe de chemin FreeBSD à retirer</label>
          <input v-model="opts.stripPathPrefix" class="input-textlike w-full font-mono" placeholder="/mnt" />
        </div>
        <div>
          <label class="block text-xs text-muted">Préfixe Linux de remplacement (vide = racine ex. /H1)</label>
          <input v-model="opts.replacePathPrefix" class="input-textlike w-full font-mono" placeholder="" />
        </div>
      </div>

      <div class="flex flex-wrap gap-4">
        <label class="flex items-center gap-2">
          <input type="checkbox" v-model="opts.adaptFreeBsdToLinux" />
          Adapter FreeBSD → Linux (zfsacl → acl_xattr, guest ftp → nobody)
        </label>
        <label class="flex items-center gap-2">
          <input type="checkbox" v-model="opts.keepSocketBuffers" />
          Conserver SO_SNDBUF / SO_RCVBUF dans socket options
        </label>
      </div>

      <div class="button-group-row flex-wrap">
        <button type="button" class="btn btn-primary" :disabled="busy" @click="pickXmlFile">
          Choisir un fichier XML XigmaNAS…
        </button>
        <button type="button" class="btn btn-secondary" :disabled="busy || !xmlText.trim()" @click="analyse">
          Analyser le XML
        </button>
        <span v-if="fileName" class="text-xs text-muted font-mono">{{ fileName }}</span>
      </div>

      <details>
        <summary class="cursor-pointer text-xs text-muted">Ou coller directement le XML XigmaNAS</summary>
        <textarea
          v-model="xmlText"
          rows="8"
          class="input-textlike w-full font-mono text-xs mt-2"
          placeholder="<xigmanas>&#10;  <samba>...</samba>&#10;</xigmanas>"
        ></textarea>
      </details>

      <div v-if="error" class="rounded-lg border border-default p-2 text-danger text-xs">{{ error }}</div>

      <div v-if="result" class="space-y-3 rounded-lg border border-default p-3">
        <div class="flex flex-wrap justify-between items-center gap-2">
          <div>
            <strong>Analyse réussie :</strong> {{ result.shareCount }} partage(s), {{ result.auxParamCount }} directive(s) <span class="font-mono">&lt;auxparam&gt;</span>.
          </div>
          <div class="button-group-row">
            <button type="button" class="btn btn-secondary text-xs" @click="downloadSmbConf">
              Télécharger smb.conf
            </button>
            <button type="button" class="btn btn-primary text-xs" @click="applyToSamba">
              Importer dans Samba (net conf)
            </button>
          </div>
        </div>

        <ul v-if="result.warnings.length" class="list-disc pl-5 text-xs text-warning">
          <li v-for="w in result.warnings" :key="w">{{ w }}</li>
        </ul>

        <details open>
          <summary class="cursor-pointer text-label">Aperçu smb.conf généré</summary>
          <pre class="mt-2 p-2 rounded border border-default font-mono text-xs overflow-x-auto max-h-64">{{ result.text }}</pre>
        </details>

        <details>
          <summary class="cursor-pointer text-label">Rapport détaillé ({{ result.report.length }} ligne(s))</summary>
          <div class="mt-2 space-y-1 max-h-56 overflow-y-auto text-xs">
            <div v-for="(line, idx) in result.report" :key="idx" :class="levelClass[line.level]">
              <span class="font-mono">[{{ line.section }}] &lt;{{ line.tag }}&gt;</span>
              <span v-if="line.mapped"> → <span class="font-mono">{{ line.mapped }}</span></span>
              — {{ line.note }}
            </div>
          </div>
        </details>
      </div>
    </div>
  </CardContainer>
</template>
