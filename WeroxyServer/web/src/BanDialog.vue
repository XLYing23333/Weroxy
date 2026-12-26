<script setup lang="ts">
import { ref } from "vue";
import { useI18n } from "vue-i18n";
import { api, ApiError } from "./api";
import { reasonText } from "./i18n";
import { durationBody, validDuration, type BanTarget } from "./bans";
import BanDuration from "./BanDuration.vue";

const { t } = useI18n();
const props = defineProps<{ target: BanTarget; initial: number | null }>();
const emit = defineEmits<{ cancel: []; saved: [status: string] }>();
const seconds = ref(props.initial);
const reason = ref("");
const busy = ref(false);
const warning = ref(false);
const acknowledged = ref(false);
const error = ref("");
async function save() {
  if (busy.value || !validDuration(seconds.value) || (warning.value && !acknowledged.value)) return;
  busy.value = true;
  error.value = "";
  try {
    const result = await api<{ status: string }>("/api/v1/bans", {
      method: "POST",
      body: JSON.stringify({ ...props.target, action: "ban", ...durationBody(seconds.value),
        reason: reason.value.trim(), confirm_self: warning.value && acknowledged.value }),
    });
    emit("saved", result.status);
  } catch (e) {
    if (e instanceof ApiError && e.code === "source_match") warning.value = true;
    else error.value = t(reasonText(e instanceof ApiError ? e.code : "invalid"));
  } finally { busy.value = false; }
}
</script>

<template>
  <el-dialog :model-value="true" append-to-body :title="target.cidrs ? t('batchBan') : t('ban')"
    width="min(480px, calc(100vw - 24px))" :before-close="() => !busy && emit('cancel')">
    <strong>{{ [t('banScope_' + target.scope), target.device, target.listen].filter(Boolean).join(" · ") }}</strong>
    <p class="networks">{{ target.cidrs?.join(", ") ?? target.cidr }}</p>
    <p class="reason">{{ t(target.scope === "global" ? "banGlobalImpact" : "scopedAccessImpact") }}</p>
    <el-form label-position="top" :disabled="busy" @submit.prevent="save">
      <el-form-item :label="t('banDuration')"><BanDuration v-model="seconds" /></el-form-item>
      <el-form-item :label="t('banReason')"><el-input v-model="reason" maxlength="160" show-word-limit /></el-form-item>
      <el-alert v-if="warning" :title="t('banSelf')" type="warning" :closable="false" show-icon />
      <el-checkbox v-if="warning" v-model="acknowledged">{{ t("banAcknowledge") }}</el-checkbox>
      <el-alert v-if="error" :title="error" type="error" :closable="false" />
    </el-form>
    <template #footer>
      <el-button :disabled="busy" @click="emit('cancel')">{{ t("cancel") }}</el-button>
      <el-button type="danger" :loading="busy" :disabled="!validDuration(seconds) || (warning && !acknowledged)" @click="save">
        {{ target.cidrs ? t("batchBan") + " (" + target.cidrs.length + ")" : t("ban") }}
      </el-button>
    </template>
  </el-dialog>
</template>
<style scoped>
.networks {overflow:auto; max-height:110px; overflow-wrap:anywhere; font-family:monospace}
</style>
