<script setup lang="ts">
/**
 * Éditeur complet des paramètres Samba (smb.conf), groupés par catégorie et
 * synchronisés directement avec `advancedOptions` (Record<string, string>).
 * Inclut des préréglages 1-clic (dont « Test Async / ZFS : strict sync = no »).
 */
import { computed, ref } from "vue";
import {
  applySambaPreset,
  normalizeSambaKey,
  sambaCategoryLabels,
  sambaParamsFor,
  sambaPresets,
  sambaValueWarning,
  type SambaCategory,
  type SambaParam,
  type SambaPreset,
} from "../samba-params";

const props = defineProps<{
  modelValue: Record<string, string>;
  scope: "global" | "share";
}>();

const emit = defineEmits<{
  (e: "update:modelValue", value: Record<string, string>): void;
}>();

const filter = ref("");

const presetsForScope = computed(() =>
  sambaPresets.filter((p) => p.scope === "both" || p.scope === props.scope)
);

const groups = computed(() => {
  const q = filter.value.trim().toLowerCase();
  const params = sambaParamsFor(props.scope).filter(
    (p) => !q || (p.key + " " + p.description + " " + sambaCategoryLabels[p.category]).toLowerCase().includes(q)
  );
  const out: { cat: SambaCategory; label: string; params: SambaParam[] }[] = [];
  for (const p of params) {
    let g = out.find((x) => x.cat === p.category);
    if (!g) out.push((g = { cat: p.category, label: sambaCategoryLabels[p.category], params: [] }));
    g.params.push(p);
  }
  return out;
});

function findExistingKey(key: string): string | undefined {
  const nk = normalizeSambaKey(key);
  return Object.keys(props.modelValue ?? {}).find((k) => normalizeSambaKey(k) === nk);
}

function getVal(p: SambaParam): string {
  const existing = findExistingKey(p.key);
  return existing ? (props.modelValue[existing] ?? "") : "";
}

function setVal(p: SambaParam, rawValue: string) {
  const next: Record<string, string> = { ...(props.modelValue ?? {}) };
  const existing = findExistingKey(p.key);
  const v = rawValue.trim();
  if (!v) {
    if (existing) delete next[existing];
  } else {
    if (existing && existing !== p.key) delete next[existing];
    next[p.key] = v;
  }
  emit("update:modelValue", next);
}

function toggleVfs(p: SambaParam, mod: string) {
  const items = getVal(p).split(/[\s,]+/).filter(Boolean);
  const idx = items.indexOf(mod);
  const updated = idx >= 0 ? items.filter((x) => x !== mod) : [...items, mod];
  setVal(p, updated.join(" "));
}

function applyPreset(preset: SambaPreset) {
  const next = applySambaPreset(props.modelValue ?? {}, preset, props.scope);
  emit("update:modelValue", next);
}

function placeholder(p: SambaParam): string {
  return p.default ? `${p.default} (défaut)` : "(non défini)";
}

function activeCountInGroup(params: SambaParam[]): number {
  return params.filter((p) => getVal(p) !== "").length;
}
</script>

<template>
  <div class="space-y-3">
    <div class="rounded-lg border border-default p-3 space-y-2">
      <div class="text-label">Préréglages rapides Samba / ZFS</div>
      <div class="flex flex-wrap gap-2">
        <button
          v-for="preset in presetsForScope"
          :key="preset.id"
          type="button"
          class="btn btn-secondary text-xs"
          :title="preset.description"
          @click="applyPreset(preset)"
        >
          {{ preset.label }}
        </button>
      </div>
      <div class="text-xs text-muted">
        Astuce : le préréglage « strict sync = no + AIO + io_uring » modifie les champs ci-dessous puis cliquez sur « Apply » en bas de la carte.
      </div>
    </div>

    <div class="flex flex-row flex-wrap gap-3 items-center">
      <input
        v-model="filter"
        class="input-textlike w-72"
        placeholder="Filtrer les options Samba (ex. strict sync, aio, vfs)…"
      />
      <span class="text-xs text-muted">
        {{ sambaParamsFor(scope).length }} paramètres pris en charge
      </span>
    </div>

    <details
      v-for="g in groups"
      :key="g.cat"
      class="rounded-lg border border-default px-3 py-2"
      :open="g.cat === 'sync_aio' || !!filter.trim()"
    >
      <summary class="cursor-pointer text-label">
        {{ g.label }}
        <span v-if="activeCountInGroup(g.params)" class="ml-2 text-xs text-muted">
          ({{ activeCountInGroup(g.params) }} défini(s))
        </span>
      </summary>
      <div class="mt-2 grid grid-cols-1 lg:grid-cols-2 gap-x-6 gap-y-3">
        <div v-for="p in g.params" :key="p.key">
          <label class="block text-sm">
            <span class="font-mono">{{ p.key }}</span>
          </label>

          <select
            v-if="p.type === 'bool'"
            class="input-textlike w-full"
            :value="getVal(p)"
            @change="setVal(p, ($event.target as HTMLSelectElement).value)"
          >
            <option value="">{{ placeholder(p) }}</option>
            <option value="yes">yes</option>
            <option value="no">no</option>
          </select>

          <select
            v-else-if="p.type === 'enum'"
            class="input-textlike w-full"
            :value="getVal(p)"
            @change="setVal(p, ($event.target as HTMLSelectElement).value)"
          >
            <option value="">{{ placeholder(p) }}</option>
            <option v-for="o in p.values" :key="o" :value="o">{{ o }}</option>
          </select>

          <div v-else-if="p.type === 'vfs'" class="flex flex-wrap gap-3 text-sm mt-1">
            <label v-for="mod in p.values" :key="mod" class="flex items-center gap-1">
              <input
                type="checkbox"
                :checked="getVal(p).split(/[\s,]+/).includes(mod)"
                @change="toggleVfs(p, mod)"
              />
              <span class="font-mono text-xs">{{ mod }}</span>
            </label>
          </div>

          <input
            v-else
            class="input-textlike w-full"
            :class="{ 'font-mono': ['octal', 'size', 'list', 'int'].includes(p.type) }"
            :value="getVal(p)"
            :placeholder="placeholder(p)"
            @change="setVal(p, ($event.target as HTMLInputElement).value)"
          />

          <div class="text-xs text-muted mt-0.5">{{ p.description }}</div>
          <div v-if="p.warning" class="text-xs text-warning">{{ p.warning }}</div>
          <div v-if="sambaValueWarning(p, getVal(p), modelValue)" class="text-xs text-danger">
            {{ sambaValueWarning(p, getVal(p), modelValue) }}
          </div>
        </div>
      </div>
    </details>
  </div>
</template>
