<script setup lang="ts">
import { describeDangerous } from "@/common/smb-safety";
/**
 * Gestionnaire de sauvegardes locales Samba + ksmbd dans Cockpit :
 *  - création d'instantanés nommés dans /var/lib/cockpit-file-sharing/backups/
 *  - téléchargement (.json) et téléversement (upload .json) depuis/vers le NAS
 *  - bascule / restauration en 1 clic entre sauvegardes locales pour tester plusieurs configs
 *    (avec sauvegarde automatique de sécurité avant chaque restauration)
 */
import { onMounted, ref } from "vue";
import { Upload } from "@45drives/houston-common-lib";
import { CardContainer, assertConfirm, pushNotification, Notification } from "@45drives/houston-common-ui";
import {
  BACKUPS_DIR,
  SmbConfigBackupManager,
  backupReasonLabel,
  serializeBackupBundle,
  type SmbConfigBackupBundle,
  type SmbConfigBackupSummary,
} from "../smb-config-backups";

const props = defineProps<{
  smbConfPath?: string;
}>();

const emit = defineEmits<{
  (e: "restored"): void;
}>();

const manager = new SmbConfigBackupManager();

const backups = ref<SmbConfigBackupSummary[]>([]);
const busy = ref(false);
const newBackupName = ref("");
const restoreSamba = ref(true);
const restoreKsmbd = ref(true);
const switchToBackupBackend = ref(true);
const persistAtBoot = ref(false);
const inspected = ref<SmbConfigBackupBundle | null>(null);
const lastLog = ref<string[]>([]);

async function refresh() {
  busy.value = true;
  try {
    backups.value = await manager.listBackups();
  } catch (e: any) {
    pushNotification(new Notification("Lecture des backups impossible", e?.message ?? String(e), "error"));
  } finally {
    busy.value = false;
  }
}

defineExpose({ refresh });

async function createManualBackup() {
  busy.value = true;
  try {
    const label = newBackupName.value.trim() || "profil-test";
    const created = await manager.createBackup({
      name: label,
      reason: "manual",
      smbConfPath: props.smbConfPath || "/etc/samba/smb.conf",
    });
    newBackupName.value = "";
    pushNotification(
      new Notification(
        "Sauvegarde locale créée",
        `${created.name} (${created.id}.json) enregistré dans ${BACKUPS_DIR}.`,
        "success",
        6000
      )
    );
    await refresh();
  } catch (e: any) {
    pushNotification(new Notification("Création du backup impossible", e?.message ?? String(e), "error"));
  } finally {
    busy.value = false;
  }
}

async function uploadBackupFile() {
  const res = await Upload.text(".json");
  await res.match(
    async (rawText) => {
      busy.value = true;
      try {
        const stored = await manager.uploadBackup(rawText, newBackupName.value.trim() || undefined);
        newBackupName.value = "";
        pushNotification(
          new Notification(
            "Backup téléversé sur le NAS",
            `Stocké localement sous ${stored.id}.json dans ${BACKUPS_DIR}.`,
            "success",
            7000
          )
        );
        await refresh();
      } catch (e: any) {
        pushNotification(new Notification("Import du backup refusé", e?.message ?? String(e), "error", 10000));
      } finally {
        busy.value = false;
      }
    },
    async (err) => {
      if (err) {
        pushNotification(new Notification("Lecture du fichier annulée", err?.message ?? String(err), "warning"));
      }
    }
  );
}

async function downloadBackup(id: string) {
  busy.value = true;
  try {
    const bundle = await manager.readBackup(id);
    const json = serializeBackupBundle(bundle);
    const blob = new Blob([json], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${bundle.id}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (e: any) {
    pushNotification(new Notification("Téléchargement impossible", e?.message ?? String(e), "error"));
  } finally {
    busy.value = false;
  }
}

async function inspectBackup(id: string) {
  if (inspected.value?.id === id) {
    inspected.value = null;
    return;
  }
  busy.value = true;
  try {
    inspected.value = await manager.readBackup(id);
  } catch (e: any) {
    pushNotification(new Notification("Lecture du backup impossible", e?.message ?? String(e), "error"));
  } finally {
    busy.value = false;
  }
}

async function restoreBackup(b: SmbConfigBackupSummary) {
  const parts: string[] = [];
  if (restoreSamba.value && (b.hasSambaConf || b.hasSambaRegistry)) parts.push("Samba (smb.conf + registre)");
  if (restoreKsmbd.value && b.hasKsmbdConf) parts.push("ksmbd (ksmbd.conf)");
  if (!parts.length) {
    pushNotification(
      new Notification("Rien à restaurer", "Aucune des sections cochées n'est présente dans ce backup.", "warning")
    );
    return;
  }

  const bodyLines = [
    `Restaurer « ${b.name} » (${b.id}) :`,
    `• Sections appliquées : ${parts.join(" + ")}`,
    "• Un backup automatique de la configuration actuelle sera créé avant application.",
  ];
  if (switchToBackupBackend.value && (b.activeBackend === "samba" || b.activeBackend === "ksmbd")) {
    bodyLines.push(`• Le moteur SMB actif sera basculé sur : ${b.activeBackend}.`);
  } else {
    bodyLines.push("• Le moteur SMB actuellement actif sera simplement rechargé.");
  }

  const confirmed = await assertConfirm({
    header: `Basculer vers le backup « ${b.name} » ?`,
    body: bodyLines.join("\n"),
    dangerous: false,
  });
  if (confirmed.isErr()) return;

  busy.value = true;
  lastLog.value = [];
  try {
    const restoreOpts = {
      restoreSamba: restoreSamba.value,
      restoreKsmbd: restoreKsmbd.value,
      switchToBackupBackend: switchToBackupBackend.value,
      persistAtBoot: persistAtBoot.value,
      autoBackupBeforeRestore: true,
      smbConfPath: props.smbConfPath || "/etc/samba/smb.conf",
    };
    let out = await manager.restoreBackup(b.id, restoreOpts);
    // Directives qui exécutent des commandes en root : rien n'a été écrit ; confirmation explicite
    if (!out.ok && out.dangerousDirectives?.length) {
      busy.value = false;
      const conf2 = await assertConfirm({
        header: `ATTENTION : ${out.dangerousDirectives.length} directive(s) exécutent des commandes en root`,
        body:
          (b.reason === "uploaded" ? "Ce backup a été TÉLÉVERSÉ : il ne vient pas forcément de ce NAS.\n" : "") +
          "Ces directives lancent des programmes sur le NAS, avec les droits root. Restaurez-les seulement si vous les reconnaissez :\n\n" +
          describeDangerous(out.dangerousDirectives),
        dangerous: true,
      });
      if (conf2.isErr()) return;
      busy.value = true;
      out = await manager.restoreBackup(b.id, { ...restoreOpts, allowDangerousDirectives: true });
    }
    lastLog.value = [...out.steps, ...out.warnings.map((w) => `⚠ ${w}`)];
    if (out.ok) {
      pushNotification(
        new Notification(
          `Backup « ${b.name} » appliqué`,
          out.steps.join("\n") + (out.warnings.length ? "\n" + out.warnings.join("\n") : ""),
          out.warnings.length ? "warning" : "success",
          10000
        )
      );
      await refresh();
      emit("restored");
    } else {
      pushNotification(
        new Notification(
          `Restauration échouée (${b.name})`,
          (out.error ?? "Erreur inconnue") + (out.rolledBack ? "\nRollback automatique effectué." : ""),
          "error",
          12000
        )
      );
      await refresh();
    }
  } finally {
    busy.value = false;
  }
}

async function removeBackup(b: SmbConfigBackupSummary) {
  const confirmed = await assertConfirm({
    header: `Supprimer le backup « ${b.name} » ?`,
    body: `Le fichier local ${BACKUPS_DIR}/${b.id}.json sera supprimé définitivement.`,
    dangerous: true,
  });
  if (confirmed.isErr()) return;

  busy.value = true;
  try {
    await manager.deleteBackup(b.id);
    if (inspected.value?.id === b.id) inspected.value = null;
    pushNotification(new Notification("Backup supprimé", b.id, "info", 4000));
    await refresh();
  } catch (e: any) {
    pushNotification(new Notification("Suppression impossible", e?.message ?? String(e), "error"));
  } finally {
    busy.value = false;
  }
}

function formatDate(iso: string): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString();
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} o`;
  return `${(bytes / 1024).toFixed(1)} Ko`;
}

onMounted(refresh);
</script>

<template>
  <CardContainer>
    <template #header>
      <div class="flex flex-wrap justify-between items-center gap-2 w-full">
        <span>Backups locaux Samba &amp; ksmbd (profils de test)</span>
        <button type="button" class="btn btn-secondary text-xs" :disabled="busy" @click="refresh">
          Actualiser
        </button>
      </div>
    </template>

    <div class="space-y-3 text-sm">
      <div class="text-xs text-muted">
        Stockage local sur le NAS : <span class="font-mono">{{ BACKUPS_DIR }}</span> (fichiers JSON sans mots de passe).
        Un backup automatique est créé avant chaque bascule Samba ↔ ksmbd et avant chaque restauration.
      </div>

      <!-- Création et Upload -->
      <div class="flex flex-wrap items-center gap-2">
        <input
          v-model="newBackupName"
          type="text"
          class="input-textlike flex-1 min-w-[200px]"
          placeholder="Nom du profil (ex. strict-sync-no, xigmanas-orig, ksmbd-nfs)…"
          @keyup.enter="createManualBackup"
        />
        <button type="button" class="btn btn-primary" :disabled="busy" @click="createManualBackup">
          Sauvegarder maintenant
        </button>
        <button type="button" class="btn btn-secondary" :disabled="busy" @click="uploadBackupFile">
          Téléverser (.json)
        </button>
      </div>

      <!-- Options de bascule / restauration -->
      <div class="rounded-lg border border-default p-2 flex flex-wrap gap-x-4 gap-y-1 text-xs">
        <span class="font-semibold">Options lors d'une bascule vers un backup :</span>
        <label class="inline-flex items-center gap-1">
          <input type="checkbox" v-model="restoreSamba" />
          Restaurer Samba (smb.conf + registre)
        </label>
        <label class="inline-flex items-center gap-1">
          <input type="checkbox" v-model="restoreKsmbd" />
          Restaurer ksmbd.conf
        </label>
        <label class="inline-flex items-center gap-1">
          <input type="checkbox" v-model="switchToBackupBackend" />
          Basculer aussi sur le moteur actif du backup (Samba ↔ ksmbd)
        </label>
        <label v-if="switchToBackupBackend" class="inline-flex items-center gap-1">
          <input type="checkbox" v-model="persistAtBoot" />
          Persister le moteur au démarrage
        </label>
      </div>

      <!-- Liste des backups locaux -->
      <div v-if="backups.length === 0" class="rounded-lg border border-default p-3 text-xs text-muted">
        Aucun backup local enregistré pour l'instant. Cliquez sur « Sauvegarder maintenant » ou basculez entre Samba et ksmbd pour créer votre premier instantané.
      </div>

      <div v-else class="space-y-2 max-h-96 overflow-y-auto pr-1">
        <div
          v-for="b in backups"
          :key="b.id"
          class="rounded-lg border border-default p-2.5 flex flex-col gap-2"
        >
          <div class="flex flex-wrap justify-between items-start gap-2">
            <div class="space-y-0.5 min-w-0">
              <div class="font-semibold flex flex-wrap items-center gap-2">
                <span>{{ b.name }}</span>
                <span class="text-xs px-1.5 py-0.5 rounded border border-default font-normal">
                  {{ backupReasonLabel(b.reason) }}
                </span>
                <span class="text-xs px-1.5 py-0.5 rounded border border-default font-mono font-normal">
                  moteur : {{ b.activeBackend }}
                </span>
              </div>
              <div class="text-xs text-muted font-mono break-all">
                {{ formatDate(b.createdAt) }} · {{ formatSize(b.sizeBytes) }}
                <template v-if="b.hostname"> · {{ b.hostname }}</template>
                · contenu :
                {{
                  [
                    b.hasSambaRegistry ? "Samba(registre)" : null,
                    b.hasSambaConf ? "smb.conf" : null,
                    b.hasKsmbdConf ? "ksmbd.conf" : null,
                  ]
                    .filter(Boolean)
                    .join(" + ") || "vide"
                }}
              </div>
            </div>

            <div class="button-group-row flex-wrap">
              <button
                type="button"
                class="btn btn-primary text-xs"
                :disabled="busy"
                @click="restoreBackup(b)"
              >
                Basculer sur ce backup
              </button>
              <button
                type="button"
                class="btn btn-secondary text-xs"
                :disabled="busy"
                @click="inspectBackup(b.id)"
              >
                {{ inspected?.id === b.id ? "Fermer" : "Aperçu" }}
              </button>
              <button
                type="button"
                class="btn btn-secondary text-xs"
                :disabled="busy"
                @click="downloadBackup(b.id)"
              >
                Télécharger
              </button>
              <button
                type="button"
                class="btn btn-danger text-xs"
                :disabled="busy"
                @click="removeBackup(b)"
              >
                Supprimer
              </button>
            </div>
          </div>

          <!-- Aperçu détaillé du backup sélectionné -->
          <div v-if="inspected?.id === b.id" class="border-t border-default pt-2 space-y-2 text-xs">
            <div v-if="inspected.samba.registryConf">
              <div class="font-semibold mb-1">Registre Samba (net conf list)</div>
              <pre class="font-mono whitespace-pre-wrap rounded border border-default p-2 max-h-48 overflow-y-auto">{{ inspected.samba.registryConf }}</pre>
            </div>
            <div v-if="inspected.samba.smbConf">
              <div class="font-semibold mb-1">{{ inspected.smbConfPath }}</div>
              <pre class="font-mono whitespace-pre-wrap rounded border border-default p-2 max-h-36 overflow-y-auto">{{ inspected.samba.smbConf }}</pre>
            </div>
            <div v-if="inspected.ksmbd.ksmbdConf">
              <div class="font-semibold mb-1">{{ inspected.ksmbdConfPath }}</div>
              <pre class="font-mono whitespace-pre-wrap rounded border border-default p-2 max-h-48 overflow-y-auto">{{ inspected.ksmbd.ksmbdConf }}</pre>
            </div>
          </div>
        </div>
      </div>

      <!-- Journal de la dernière restauration -->
      <div v-if="lastLog.length" class="rounded-lg border border-default p-2 text-xs space-y-0.5">
        <div class="font-semibold">Dernière opération de backup / restauration</div>
        <div v-for="(line, i) in lastLog" :key="i" class="font-mono">{{ line }}</div>
      </div>
    </div>
  </CardContainer>
</template>
