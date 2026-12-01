<script setup lang="ts">
import { describeDangerous } from "@/common/smb-safety";
/**
 * Panneau de bascule sécurisée Samba (smbd) ↔ ksmbd (noyau Linux) sur le port 445.
 * Affiche le moteur actif, les comptes manquants entre tdbsam et ksmbdpwd.db,
 * permet de convertir ksmbd.conf → Samba (avec strict sync = no en 1 clic) et de
 * basculer avec validation testparm + rollback automatique en cas d'échec.
 */
import { onMounted, reactive, ref } from "vue";
import { CardContainer, assertConfirm, pushNotification, Notification } from "@45drives/houston-common-ui";
import { KsmbdManager } from "@/tabs/ksmbd/ksmbd-manager";
import {
  SmbBackendSwitcher,
  convertKsmbdToSamba,
  defaultKsmbdToSambaOptions,
  type KsmbdToSambaResult,
  type SmbBackend,
  type SmbBackendStatus,
} from "../smb-backend-switcher";

const props = defineProps<{
  smbConfPath?: string;
}>();

const emit = defineEmits<{
  (e: "switched", target: SmbBackend): void;
}>();

const switcher = new SmbBackendSwitcher();
const ksmbdManager = new KsmbdManager();

const status = ref<SmbBackendStatus | null>(null);
const busy = ref(false);
const persistAtBoot = ref(false);
const syncFromKsmbd = ref(true);
const convOpts = reactive(defaultKsmbdToSambaOptions());
const preview = ref<KsmbdToSambaResult | null>(null);
const lastLog = ref<string[]>([]);

async function refresh() {
  busy.value = true;
  try {
    status.value = await switcher.probe(props.smbConfPath || "/etc/samba/smb.conf");
  } catch (e: any) {
    pushNotification(new Notification("Sonde SMB impossible", e?.message ?? String(e), "error"));
  } finally {
    busy.value = false;
  }
}

async function generatePreview() {
  busy.value = true;
  try {
    const kText = await ksmbdManager.readConf();
    if (!kText.trim()) {
      pushNotification(new Notification("ksmbd.conf vide ou absent", "Impossible de convertir vers Samba.", "warning"));
      return;
    }
    preview.value = convertKsmbdToSamba(kText, { ...convOpts });
  } catch (e: any) {
    pushNotification(new Notification("Conversion impossible", e?.message ?? String(e), "error"));
  } finally {
    busy.value = false;
  }
}

async function doSwitch(target: SmbBackend) {
  const targetLabel = target === "samba" ? "Samba (smbd)" : "ksmbd (noyau)";
  const warnLines = [
    `Cette action va arrêter le serveur SMB actif et démarrer ${targetLabel} sur le port TCP 445.`,
    "Un backup local complet (Samba + ksmbd) sera automatiquement créé avant la bascule.",
    "Les connexions SMB en cours seront interrompues quelques secondes.",
    persistAtBoot.value
      ? `Persistance au démarrage activée : ${targetLabel} démarrera automatiquement au boot.`
      : "Mode test temporaire : le service activé au démarrage n'est PAS modifié.",
  ];
  if (target === "samba" && syncFromKsmbd.value) {
    warnLines.push("La configuration /etc/ksmbd/ksmbd.conf sera convertie, validée par testparm et importée dans le registre Samba.");
  }

  const confirmed = await assertConfirm({
    header: `Basculer vers ${targetLabel} ?`,
    body: warnLines.join("\n"),
    dangerous: false,
  });
  if (confirmed.isErr()) return;

  busy.value = true;
  lastLog.value = [];
  try {
    let importConvertedConfig: string | undefined;
    if (target === "samba" && syncFromKsmbd.value) {
      const kText = await ksmbdManager.readConf();
      if (kText.trim()) {
        const conv = convertKsmbdToSamba(kText, { ...convOpts });
        preview.value = conv;
        importConvertedConfig = conv.text;
      }
    }

    const switchOpts = {
      persistAtBoot: persistAtBoot.value,
      importConvertedConfig,
      smbConfPath: props.smbConfPath || "/etc/samba/smb.conf",
    };
    let res = await switcher.switchTo(target, switchOpts);
    // Directives qui exécutent des commandes en root : rien n'a été modifié ; confirmation explicite
    if (!res.ok && res.dangerousDirectives?.length) {
      const conf2 = await assertConfirm({
        header: `ATTENTION : ${res.dangerousDirectives.length} directive(s) exécutent des commandes en root`,
        body:
          "La configuration convertie depuis ksmbd.conf contient des directives qui lancent des programmes sur le NAS, avec les droits root. Continuez seulement si vous les reconnaissez :\n\n" +
          describeDangerous(res.dangerousDirectives),
        dangerous: true,
      });
      if (conf2.isErr()) return;
      res = await switcher.switchTo(target, { ...switchOpts, allowDangerousDirectives: true });
    }
    lastLog.value = [...res.steps, ...res.warnings.map((w) => `⚠ ${w}`)];
    if (res.ok) {
      pushNotification(
        new Notification(
          `Basculé vers ${targetLabel}`,
          res.steps.join("\n") + (res.warnings.length ? "\n" + res.warnings.join("\n") : ""),
          res.warnings.length ? "warning" : "success",
          10000
        )
      );
      await refresh();
      emit("switched", target);
    } else {
      pushNotification(
        new Notification(
          `Bascule vers ${targetLabel} annulée`,
          (res.error ?? "Erreur inconnue") + (res.rolledBack ? "\nRollback automatique effectué." : ""),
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

defineExpose({ refresh });

onMounted(refresh);
</script>

<template>
  <CardContainer>
    <template #header>
      <div class="flex flex-wrap justify-between items-center gap-2 w-full">
        <span>Bascule de moteur SMB : Samba (smbd) ↔ ksmbd (noyau)</span>
        <button type="button" class="btn btn-secondary text-xs" :disabled="busy" @click="refresh">
          Actualiser l'état
        </button>
      </div>
    </template>

    <div v-if="status" class="space-y-3 text-sm">
      <div class="grid grid-cols-1 md:grid-cols-3 gap-2">
        <div class="rounded-lg border border-default p-2">
          <div class="text-xs text-muted">Moteur actif (port 445)</div>
          <div class="font-semibold">
            <span v-if="status.activeBackend === 'samba'" class="text-success">Samba ({{ status.sambaService }})</span>
            <span v-else-if="status.activeBackend === 'ksmbd'" class="text-success">ksmbd (noyau Linux)</span>
            <span v-else-if="status.activeBackend === 'both'" class="text-danger">Conflit : les deux sont actifs !</span>
            <span v-else class="text-warning">Aucun serveur SMB actif</span>
          </div>
          <div v-if="status.port445Holder" class="text-xs font-mono text-muted truncate" :title="status.port445Holder">
            :445 {{ status.port445Holder }}
          </div>
        </div>

        <div class="rounded-lg border border-default p-2">
          <div class="text-xs text-muted">Samba ({{ status.sambaService }})</div>
          <div>
            {{ status.sambaInstalled ? "Installé" : "Non installé (apt install samba)" }} —
            {{ status.sambaActive ? "actif" : "arrêté" }}
            ({{ status.sambaEnabled ? "au boot" : "manuel" }})
          </div>
          <div v-if="status.sambaUsersError" class="text-xs text-warning">Comptes Samba inconnus : {{ status.sambaUsersError }}</div>
          <div v-else class="text-xs text-muted">Comptes Samba : {{ status.sambaUsers.join(", ") || "aucun" }}</div>
        </div>

        <div class="rounded-lg border border-default p-2">
          <div class="text-xs text-muted">ksmbd (ksmbd.service)</div>
          <div>
            {{ status.ksmbdInstalled ? "Installé" : "Non installé" }} —
            {{ status.ksmbdActive ? "actif" : "arrêté" }}
            ({{ status.ksmbdEnabled ? "au boot" : "manuel" }})
          </div>
          <div v-if="status.ksmbdUsersError" class="text-xs text-warning">Comptes ksmbd inconnus : {{ status.ksmbdUsersError }}</div>
          <div v-else class="text-xs text-muted">Comptes ksmbd : {{ status.ksmbdUsers.join(", ") || "aucun" }}</div>
        </div>
      </div>

      <div v-if="status.missingSambaUsers.length" class="rounded-lg border border-default p-2 text-xs text-warning">
        Comptes présents dans ksmbd mais sans mot de passe Samba :
        <span class="font-mono">{{ status.missingSambaUsers.join(", ") }}</span>.
        Avant de tester Samba, créez leur mot de passe (<span class="font-mono">smbpasswd -a {{ status.missingSambaUsers[0] }}</span>).
      </div>

      <div class="rounded-lg border border-default p-3 space-y-2">
        <div class="text-label">Options de bascule</div>
        <div class="flex flex-wrap gap-4">
          <label class="flex items-center gap-2">
            <input type="checkbox" v-model="persistAtBoot" />
            Rendre persistant au démarrage (enable/disable systemd — décoché = test temporaire réversible au reboot)
          </label>
          <label v-if="status.ksmbdConfExists" class="flex items-center gap-2">
            <input type="checkbox" v-model="syncFromKsmbd" />
            Convertir et importer <span class="font-mono">ksmbd.conf</span> dans Samba avant démarrage
          </label>
        </div>

        <div v-if="syncFromKsmbd && status.ksmbdConfExists" class="flex flex-wrap gap-4 pl-4 text-xs">
          <label class="flex items-center gap-1.5">
            <input type="checkbox" v-model="convOpts.enableAsyncStrictSyncNo" />
            Activer <span class="font-mono">strict sync = no</span> + AIO + <span class="font-mono">io_uring</span> (test ZFS)
          </label>
          <label class="flex items-center gap-1.5">
            <input type="checkbox" v-model="convOpts.keepDualNfsSafe" />
            Garder les réglages cohabitation NFSv4
          </label>
          <label class="flex items-center gap-1.5">
            <input type="checkbox" v-model="convOpts.nasPureSmb3" />
            NAS SMB3 pur (couper NetBIOS / impression)
          </label>
        </div>

        <div class="button-group-row flex-wrap pt-1">
          <button
            type="button"
            class="btn btn-primary"
            :disabled="busy || !status.sambaInstalled || status.activeBackend === 'samba'"
            @click="doSwitch('samba')"
          >
            Basculer sur Samba (smbd)
          </button>
          <button
            type="button"
            class="btn btn-primary"
            :disabled="busy || !status.ksmbdInstalled || !status.ksmbdConfExists || status.activeBackend === 'ksmbd'"
            @click="doSwitch('ksmbd')"
          >
            Basculer sur ksmbd (noyau)
          </button>
          <button
            v-if="status.ksmbdConfExists"
            type="button"
            class="btn btn-secondary text-xs"
            :disabled="busy"
            @click="generatePreview"
          >
            Prévisualiser ksmbd.conf → Samba
          </button>
        </div>
      </div>

      <details v-if="preview" open class="rounded-lg border border-default p-3">
        <summary class="cursor-pointer text-label">Aperçu de la configuration Samba générée depuis ksmbd.conf</summary>
        <pre class="mt-2 p-2 rounded border border-default font-mono text-xs overflow-x-auto max-h-60">{{ preview.text }}</pre>
      </details>

      <div v-if="lastLog.length" class="rounded-lg border border-default p-2 text-xs font-mono space-y-0.5">
        <div v-for="(line, i) in lastLog" :key="i">{{ line }}</div>
      </div>
    </div>
  </CardContainer>
</template>
