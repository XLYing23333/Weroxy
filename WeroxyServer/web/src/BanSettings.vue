<script setup lang="ts">
import { computed, reactive, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { api, ApiError, type Device, type Settings } from "./api";
import { reasonText } from "./i18n";
import { notify } from "./notice";
import { durationBody, validDuration, type BanTarget } from "./bans";
import BanDialog from "./BanDialog.vue";
import BanDuration from "./BanDuration.vue";
import BanExpiry from "./BanExpiry.vue";
import { usePoll } from "./poll";

type Event = { id: number; cidr: string; scope: string; key: string; source: string; reason: string;
  event: string; event_at: string; created_at: string; expires_at: string | null };
const props = defineProps<{ settings: Settings["bans"] }>();
const { t } = useI18n();
const draft = reactive({ ...props.settings });
const savedDefault = ref(props.settings.default_sec);
const saving = ref(false);
const target = ref<BanTarget | null>(null);
const cidr = ref("");
const globals = ref<Device["rules"]>([]);
const page = ref(1);
const shown = computed(() => globals.value.slice((page.value - 1) * 10, page.value * 10));
const historyOpen = ref(false);
const history = ref<Event[]>([]);
const next = ref(0);
const search = ref("");
const query = ref("");
const busy = ref(false);
const removing = ref("");
const { stale, wake } = usePoll(async (signal) => {
  const result = await api<{rules: Device["rules"]}>("/api/v1/bans", {signal});
  globals.value = result.rules;
  page.value = Math.min(page.value, Math.ceil(result.rules.length / 10) || 1);
}, () => 15000);
watch(() => props.settings, value => {
  Object.assign(draft, value);
  savedDefault.value = value.default_sec;
});
function fail(e: unknown) {
  notify({ title: t("noticeActionFailed"), message: t(reasonText(e instanceof ApiError ? e.code : "invalid")), tone: "error" });
}
async function save() {
  if (saving.value || !validDuration(draft.default_sec)) return;
  saving.value = true;
  try {
    await api("/api/v1/settings/bans", { method: "PUT", body: JSON.stringify({
      ...durationBody(draft.default_sec), escalate: draft.escalate, multiplier: draft.multiplier,
    }) });
    savedDefault.value = draft.default_sec;
    notify({title:t("saved"),tone:"success"});
  } catch (e) { fail(e); }
  finally { saving.value = false; }
}
function added() {
  target.value = null;
  cidr.value = "";
  notify({title:t("noticeBanned"),tone:"success"});
  wake();
}
async function remove(network: string) {
  if (removing.value) return;
  removing.value = network;
  try {
    await api("/api/v1/bans/delete", { method:"POST", body:JSON.stringify({scope:"global",cidr:network,action:"ban"}) });
    notify({title:t("noticeUnbanned"),tone:"success"});
    wake();
  } catch (e) { fail(e); }
  finally { removing.value = ""; }
}
async function events(before = 0) {
  if (busy.value) return;
  busy.value = true;
  if (!before) {
    query.value = search.value.trim();
    history.value = [];
    next.value = 0;
  }
  try {
    const result = await api<{ items: Event[]; next: number }>("/api/v1/bans/history?" +
      new URLSearchParams({before: String(before), q: query.value}));
    history.value = history.value.concat(result.items);
    next.value = result.next;
  } catch (e) { fail(e); }
  finally { busy.value = false; }
}
const date = (text: string) => new Date(text).toLocaleString();
</script>
<template>
  <section class="form-block ban-settings">
    <header class="management-head">
      <h3>{{ t("banDefaults") }}</h3>
      <el-button size="small" @click="historyOpen = true">{{ t("banHistory") }}</el-button>
    </header>
    <el-form label-position="top" :disabled="saving" @submit.prevent="save">
      <el-form-item :label="t('banDefaultLabel')"><BanDuration v-model="draft.default_sec" /></el-form-item>
      <div class="management-head">
        <label for="login-escalation">{{ t("banEscalate") }}</label>
        <el-switch id="login-escalation" v-model="draft.escalate" />
      </div>
      <p class="reason">{{ t("banEscalateHint") }}</p>
      <el-form-item v-if="draft.escalate" :label="t('banMultiplier')">
        <el-input-number v-model="draft.multiplier" :min="2" :max="10" :precision="0" />
      </el-form-item>
      <el-button type="primary" native-type="submit" :loading="saving" :disabled="!validDuration(draft.default_sec)">{{ t("save") }}</el-button>
    </el-form>
    <el-divider />
    <h3>{{ t("globalAccess") }}</h3>
    <p class="reason">{{ t("banGlobalImpact") }}</p>
    <form class="inline-row" @submit.prevent="target = {scope:'global', cidr:cidr.trim()}">
      <el-input v-model="cidr" aria-label="CIDR" placeholder="192.0.2.0/24" maxlength="128" />
      <el-button native-type="submit" :disabled="!cidr.trim()">{{ t("ban") }}</el-button>
    </form>
    <el-alert v-if="stale" type="warning" :title="t('stale')" :closable="false" />
    <el-table v-if="globals.length" :data="shown" size="small" row-key="cidr">
      <el-table-column label="CIDR" min-width="128"><template #default="{row}">{{ row.cidr }}<br/>{{ row.reason }}</template></el-table-column>
      <el-table-column :label="t('sessionExpires')" min-width="156"><template #default="{row}"><BanExpiry :expires="row.expires_at" /></template></el-table-column>
      <el-table-column width="94" fixed="right">
        <template #default="{row}">
          <el-popconfirm :title="t('banGlobalRemove',{cidr:row.cidr})" :confirm-button-text="t('confirm')" :cancel-button-text="t('cancel')" @confirm="remove(row.cidr)">
            <template #reference><el-button text :loading="removing===row.cidr">{{ t("unban") }}</el-button></template>
          </el-popconfirm>
        </template>
      </el-table-column>
    </el-table>
    <el-pagination v-if="globals.length>10" v-model:current-page="page" layout="prev,pager,next" :page-size="10" :total="globals.length" />
    <BanDialog v-if="target" :target="target" :initial="savedDefault" @saved="added" @cancel="target=null" />
    <el-dialog v-model="historyOpen" :title="t('banHistory')" append-to-body width="min(1080px, calc(100vw - 24px))" @open="events()">
      <p class="reason">{{ t("banHistoryHint") }}</p>
      <form class="inline-row" @submit.prevent="events()">
        <el-input v-model="search" clearable maxlength="64" :placeholder="t('banSearch')" @clear="events()" />
        <el-button native-type="submit" :loading="busy">{{ t("banFind") }}</el-button>
      </form>
      <el-table :data="history" row-key="id" max-height="52vh" size="small">
        <el-table-column :label="t('banEvent')" min-width="155">
          <template #default="{row}"><strong>{{ t("banEvent_" + row.event) }}</strong><br />{{ date(row.event_at) }}</template>
        </el-table-column>
        <el-table-column :label="t('banScope')" min-width="142">
          <template #default="{row}">{{ t("banScope_" + row.scope) }}<br />{{ row.key }}</template>
        </el-table-column>
        <el-table-column label="IP / CIDR" prop="cidr" min-width="144" />
        <el-table-column :label="t('banOrigin')" min-width="155">
          <template #default="{row}">{{ t("banOrigin_" + row.source) }}<br />{{ row.source==="guard" ? t("banLoginReason") : row.reason || "—" }}</template>
        </el-table-column>
        <el-table-column :label="t('banPeriod')" min-width="180">
          <template #default="{row}">{{ date(row.created_at) }}<br />{{ row.expires_at ? date(row.expires_at) : t("banPermanent") }}</template>
        </el-table-column>
      </el-table>
      <el-button v-if="next" :loading="busy" @click="events(next)">{{ t("loadMore") }}</el-button>
    </el-dialog>
  </section>
</template>
<style scoped>
.ban-settings .reason {line-height:1.5; margin:6px 0 12px}
.inline-row {margin-bottom:12px}
</style>
