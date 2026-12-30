<template>
  <q-card dark bordered class="q-mb-md">
    <q-card-section>
      <div class="text-subtitle2 text-grey-4 q-mb-sm">
        Real-Time Confidence &amp; Novelty Timeline (Chart.js)
      </div>
      <div style="height: 220px; position: relative">
        <canvas ref="canvasEl" />
      </div>
    </q-card-section>
  </q-card>
</template>

<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue';
import {
  Chart,
  LineController,
  LineElement,
  PointElement,
  LinearScale,
  CategoryScale,
  Tooltip,
  Legend,
  Filler,
} from 'chart.js';
import type { EcsAlert } from '../features/live-soc';

Chart.register(
  LineController,
  LineElement,
  PointElement,
  LinearScale,
  CategoryScale,
  Tooltip,
  Legend,
  Filler,
);

const props = defineProps<{ alerts: EcsAlert[] }>();
const canvasEl = ref<HTMLCanvasElement | null>(null);
let chart: Chart | null = null;

function syncChart(): void {
  if (!chart) return;
  const recent = props.alerts.slice(0, 30).reverse();
  chart.data.labels = recent.map((a) => a.receivedAt);
  if (chart.data.datasets[0]) {
    chart.data.datasets[0].data = recent.map((a) => Number((a.confidence * 100).toFixed(2)));
  }
  if (chart.data.datasets[1]) {
    chart.data.datasets[1].data = recent.map((a) => Number((a.novelty * 100).toFixed(2)));
  }
  chart.update('none');
}

onMounted(() => {
  if (!canvasEl.value) return;
  chart = new Chart(canvasEl.value, {
    type: 'line',
    data: {
      labels: [],
      datasets: [
        {
          label: 'Confidence (%)',
          data: [],
          borderColor: '#ef5350',
          backgroundColor: 'rgba(239, 83, 80, 0.15)',
          fill: true,
          tension: 0.25,
        },
        {
          label: 'Novelty (%)',
          data: [],
          borderColor: '#26c6da',
          backgroundColor: 'rgba(38, 198, 218, 0.12)',
          fill: true,
          tension: 0.25,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      scales: {
        y: { min: 0, max: 100, grid: { color: '#263238' }, ticks: { color: '#b0bec5' } },
        x: { grid: { color: '#263238' }, ticks: { color: '#b0bec5' } },
      },
      plugins: {
        legend: { labels: { color: '#eceff1' } },
      },
    },
  });
  syncChart();
});

watch(() => props.alerts.length, syncChart);

onUnmounted(() => {
  chart?.destroy();
  chart = null;
});
</script>
