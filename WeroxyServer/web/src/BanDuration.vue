<script setup lang="ts">
import { ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { presets, maxMinutes } from "./bans";

const { t } = useI18n();
const seconds = defineModel<number | null>({ required: true });
const custom = ref(false);
watch(seconds, value => {
  if (value !== null && !presets.includes(value)) custom.value = true;
}, { immediate: true });
function choose(value: number | string) {
  custom.value = value === "custom";
  if (value === "custom") seconds.value ??= 60 * 60;
  else seconds.value = value === "permanent" ? null : Number(value);
}
</script>

<template>
  <div class="ban-duration">
    <el-select :model-value="custom ? 'custom' : seconds ?? 'permanent'" :aria-label="t('banDuration')" @change="choose">
      <el-option value="permanent" :label="t('banPermanent')" />
      <el-option v-for="n in presets" :key="n" :value="n" :label="t('banFor' + n)" />
      <el-option value="custom" :label="t('custom')" />
    </el-select>
    <template v-if="custom">
      <el-input-number :model-value="seconds ? seconds / 60 : undefined" :min="1" :max="maxMinutes"
        :precision="0" :aria-label="t('globalRuleMinutes')" @update:model-value="seconds = Number($event) * 60" />
      <span>{{ t("banMinutes") }}</span>
    </template>
  </div>
</template>
<style scoped>
.ban-duration {display:flex; flex-wrap:wrap; width:100%; gap:8px; align-items:center}
.ban-duration .el-select {flex:1 1 132px; min-width:130px}
</style>
