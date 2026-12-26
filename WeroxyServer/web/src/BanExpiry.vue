<script lang="ts">
import { ref } from "vue";
const now = ref(Date.now());
let subscribers = 0;
let timer: number | undefined;
</script>
<script setup lang="ts">
import { computed, onMounted, onUnmounted } from "vue";
import { useI18n } from "vue-i18n";
import { timeLeft } from "./bans";
const props = defineProps<{ expires?: string | null }>();
const { t } = useI18n();
onMounted(() => {
  if (++subscribers === 1) {
    now.value = Date.now();
    timer = window.setInterval(() => now.value = Date.now(), 1000);
  }
});
onUnmounted(() => { if (--subscribers === 0) window.clearInterval(timer); });
const left = computed(() => props.expires && timeLeft(props.expires, now.value));
</script>

<template>
  <span v-if="!expires">{{ t("banPermanent") }}</span>
  <div v-else class="expiry">
    <span>{{ left ? t("banRemaining", { time: left }) : t("banExpired") }}</span>
    <time :datetime="expires">{{ new Date(expires).toLocaleString() }}</time>
  </div>
</template>
<style scoped>
.expiry {font-variant-numeric:tabular-nums; line-height:1.45}
time {display:block; color:var(--el-text-color-secondary); font-size:12px}
</style>
