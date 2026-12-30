<template>
  <q-page class="q-pa-md bg-grey-10 text-grey-2">
    <div class="row items-center justify-between q-mb-md">
      <div>
        <div class="text-h5 text-weight-bold">SHIELD-Prime Offline SOC</div>
        <div class="text-caption text-grey-5">
          Air-Gapped Loopback Stream ({{ wsUrl }})
        </div>
      </div>
      <div class="row q-gutter-sm items-center">
        <q-badge :color="connected ? 'positive' : 'negative'" class="q-pa-sm">
          {{ connected ? 'WS CONNECTED' : 'RECONNECTING' }}
        </q-badge>
        <q-btn dense outline color="grey-4" label="Clear" @click="alerts = []" />
      </div>
    </div>

    <div class="row q-col-gutter-md q-mb-md">
      <div class="col-6 col-md-3">
        <q-card dark bordered>
          <q-card-section>
            <div class="text-caption text-grey-5">Total Alerts</div>
            <div class="text-h4">{{ alerts.length }}</div>
          </q-card-section>
        </q-card>
      </div>
      <div class="col-6 col-md-3">
        <q-card dark bordered>
          <q-card-section>
            <div class="text-caption text-grey-5">High / Critical</div>
            <div class="text-h4 text-red-4">{{ highCritCount }}</div>
          </q-card-section>
        </q-card>
      </div>
      <div class="col-6 col-md-3">
        <q-card dark bordered>
          <q-card-section>
            <div class="text-caption text-grey-5">Telemetry Gaps</div>
            <div class="text-h4 text-amber-4">{{ gapCount }}</div>
          </q-card-section>
        </q-card>
      </div>
      <div class="col-6 col-md-3">
        <q-card dark bordered>
          <q-card-section>
            <div class="text-caption text-grey-5">Mode</div>
            <div class="text-h4 text-teal-4">AIR-GAPPED</div>
          </q-card-section>
        </q-card>
      </div>
    </div>

    <RiskTimelineChart :alerts="alerts" />

    <q-table
      dark
      bordered
      flat
      title="Live ECS 8.11 Incident Feed"
      :rows="alerts"
      :columns="columns"
      row-key="id"
      :pagination="{ rowsPerPage: 20 }"
    >
      <template #body-cell-severity="props">
        <q-td :props="props">
          <q-badge :color="severityColor(props.row.severity)">
            {{ props.row.severity.toUpperCase() }}
          </q-badge>
        </q-td>
      </template>
      <template #body-cell-techniques="props">
        <q-td :props="props">
          <q-chip
            v-for="tag in props.row.techniques"
            :key="tag"
            dense
            size="sm"
            color="blue-grey-9"
            text-color="cyan-3"
          >
            {{ tag }}
          </q-chip>
        </q-td>
      </template>
    </q-table>
  </q-page>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue';
import type { QTableColumn } from 'quasar';
import RiskTimelineChart from '../components/RiskTimelineChart.vue';
import { connectLocalSocStream, type EcsAlert, type WsStreamHandle } from '../features/live-soc';

const wsUrl = 'ws://127.0.0.1:8787/ws';
const connected = ref(false);
const alerts = ref<EcsAlert[]>([]);
let handle: WsStreamHandle | null = null;

const highCritCount = computed(
  () => alerts.value.filter((a) => a.severity === 'high' || a.severity === 'critical').length,
);
const gapCount = computed(() => alerts.value.filter((a) => a.telemetryGap).length);

const columns: QTableColumn<EcsAlert>[] = [
  { name: 'receivedAt', label: 'Time', field: 'receivedAt', align: 'left' },
  { name: 'id', label: 'Incident ID', field: 'id', align: 'left' },
  { name: 'severity', label: 'Severity', field: 'severity', align: 'left' },
  {
    name: 'confidence',
    label: 'Confidence',
    field: (r) => `${(r.confidence * 100).toFixed(1)}%`,
    align: 'right',
  },
  { name: 'techniques', label: 'MITRE / Rule', field: 'techniques', align: 'left' },
  { name: 'message', label: 'Summary', field: 'message', align: 'left' },
];

function severityColor(sev: EcsAlert['severity']): string {
  switch (sev) {
    case 'critical':
      return 'red-9';
    case 'high':
      return 'deep-orange-8';
    case 'medium':
      return 'amber-9';
    default:
      return 'blue-grey-7';
  }
}

onMounted(() => {
  handle = connectLocalSocStream(
    wsUrl,
    (alert) => alerts.value.unshift(alert),
    (state) => {
      connected.value = state;
    },
  );
});

onUnmounted(() => {
  handle?.close();
});
</script>
