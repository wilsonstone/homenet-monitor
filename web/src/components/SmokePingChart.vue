<template>
  <div>
    <div class="smoke-legend">
      <span><i class="swatch" style="background: #22c55e" /> 0% 丢包</span>
      <span><i class="swatch" style="background: #38bdf8" /> 1%~19% 丢包</span>
      <span><i class="swatch" style="background: #f59e0b" /> 20%~49% 丢包</span>
      <span><i class="swatch" style="background: #ef4444" /> ≥50% / 完全中断</span>
      <span class="smoke-note">灰色垂直烟雾 = 同周期多包延迟分布区间（Min ~ Max），实线 = 中位数</span>
    </div>
    <EChartBox :option="chartOption" :height="height" @chart-click="onClick" />
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import type { EChartsOption } from 'echarts'
import EChartBox from './EChartBox.vue'
import { useAppStore } from '@/stores/app'
import { formatTime } from '@/api/client'

export interface ICMPPoint {
  id: number
  target_id: number
  ts: number
  resolved_ip: string
  ip_version: string
  sent: number
  received: number
  loss_rate: number
  min_rtt: number | null
  max_rtt: number | null
  avg_rtt: number | null
  median_rtt: number | null
  jitter: number | null
  rtt_samples: number[]
  error_msg?: string
}

const props = withDefaults(
  defineProps<{
    points: ICMPPoint[]
    compareSeries?: Array<{ name: string; color: string; points: ICMPPoint[] }>
    height?: string
  }>(),
  { height: '320px', compareSeries: () => [] }
)

const emit = defineEmits<{
  (e: 'select-point', point: ICMPPoint): void
}>()

const app = useAppStore()

function lossColor(loss: number): string {
  if (loss <= 0) return '#22c55e'
  if (loss < 20) return '#38bdf8'
  if (loss < 50) return '#f59e0b'
  return '#ef4444'
}

function escapeHtml(input: unknown): string {
  return String(input ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

const chartOption = computed<EChartsOption>(() => {
  const isDark = app.dark
  const textColor = isDark ? '#9da7b3' : '#475569'
  const gridColor = isDark ? 'rgba(118,131,144,0.18)' : 'rgba(148,163,184,0.28)'

  const pts = props.points || []
  const smokeData = pts.map((p, idx) => [
    p.ts,
    p.min_rtt ?? 0,
    p.max_rtt ?? 0,
    p.median_rtt ?? null,
    p.loss_rate,
    idx,
  ])

  const medianPoints = pts.map((p) => ({
    value: [p.ts, p.median_rtt ?? p.avg_rtt],
    itemStyle: { color: lossColor(p.loss_rate) },
    rawPoint: p,
  }))

  const fullLossMarkers = pts
    .filter((p) => p.received === 0)
    .map((p) => ({
      value: [p.ts, 0],
      rawPoint: p,
    }))

  const series: any[] = [
    // SmokePing vertical latency range smoke bars
    {
      name: '延迟分布烟雾 (Min~Max)',
      type: 'custom',
      silent: true,
      encode: { x: 0, y: [1, 2] },
      z: 2,
      renderItem: (_params: any, api: any) => {
        const ts = api.value(0)
        const minV = api.value(1)
        const maxV = api.value(2)
        const med = api.value(3)
        if (med === null || med === undefined || Number.isNaN(med)) {
          return null
        }
        const top = api.coord([ts, maxV])
        const bot = api.coord([ts, minV])
        const width = Math.max(3, Math.min(10, api.size([1, 0])[0] * 0.55 || 5))
        return {
          type: 'rect',
          shape: {
            x: top[0] - width / 2,
            y: top[1],
            width,
            height: Math.max(2, bot[1] - top[1]),
          },
          style: {
            fill: isDark ? 'rgba(148, 163, 184, 0.28)' : 'rgba(100, 116, 139, 0.26)',
          },
        }
      },
      data: smokeData,
    },
    // Median line + color-coded packet loss dots
    {
      name: '中位数时延',
      type: 'line',
      showSymbol: true,
      symbolSize: (val: any, params: any) => {
        const loss = params?.data?.rawPoint?.loss_rate ?? 0
        return loss > 0 ? 7 : 4
      },
      lineStyle: { width: 1.8, color: '#22c55e' },
      connectNulls: false,
      z: 4,
      data: medianPoints,
    },
    // Total outage red markers along baseline
    {
      name: '完全丢包中断',
      type: 'scatter',
      symbol: 'triangle',
      symbolSize: 10,
      itemStyle: { color: '#ef4444' },
      z: 5,
      data: fullLossMarkers,
    },
  ]

  // Optional comparison series (multi-target or IPv4 vs IPv6 overlay)
  for (const cs of props.compareSeries || []) {
    series.push({
      name: cs.name,
      type: 'line',
      showSymbol: false,
      lineStyle: { width: 1.6, color: cs.color, type: 'dashed' },
      connectNulls: false,
      z: 3,
      data: cs.points.map((p) => [p.ts, p.median_rtt ?? p.avg_rtt]),
    })
  }

  return {
    animation: false,
    grid: { top: 28, left: 52, right: 20, bottom: 48 },
    tooltip: {
      trigger: 'axis',
      backgroundColor: isDark ? '#1b222c' : '#ffffff',
      borderColor: isDark ? '#263040' : '#e2e8f0',
      textStyle: { color: isDark ? '#e6edf3' : '#0f172a', fontSize: 12 },
      formatter: (params: any) => {
        const list = Array.isArray(params) ? params : [params]
        if (!list.length) return ''
        const first = list.find((x: any) => x.data?.rawPoint) || list[0]
        const raw: ICMPPoint | undefined = first?.data?.rawPoint
        const tsVal = raw?.ts ?? first?.axisValue
        let html = `<div style="font-family:monospace;margin-bottom:4px;font-weight:600">${formatTime(tsVal)}</div>`
        if (raw) {
          html += `<div>解析 IP: <span style="font-family:monospace">${escapeHtml(raw.resolved_ip || '-')} (${escapeHtml(raw.ip_version)})</span></div>`
          html += `<div>收/发包: <span style="font-family:monospace">${raw.received}/${raw.sent}</span> · 丢包率: <b style="color:${lossColor(raw.loss_rate)}">${raw.loss_rate.toFixed(1)}%</b></div>`
          if (raw.median_rtt !== null) {
            html += `<div>中位/平均: <span style="font-family:monospace">${raw.median_rtt.toFixed(2)} / ${(raw.avg_rtt ?? 0).toFixed(2)} ms</span></div>`
            html += `<div>最小/最大: <span style="font-family:monospace">${(raw.min_rtt ?? 0).toFixed(2)} ~ ${(raw.max_rtt ?? 0).toFixed(2)} ms</span> · 抖动: ${(raw.jitter ?? 0).toFixed(2)} ms</div>`
          } else if (raw.error_msg) {
            html += `<div style="color:#ef4444">错误: ${escapeHtml(raw.error_msg)}</div>`
          }
          html += `<div style="color:#9da7b3;font-size:11px;margin-top:3px">点击数据点查看原始包详情</div>`
        } else {
          for (const item of list) {
            const v = Array.isArray(item.value) ? item.value[1] : item.value
            if (v !== null && v !== undefined) {
              html += `<div>${item.marker} ${escapeHtml(item.seriesName)}: <b>${Number(v).toFixed(2)} ms</b></div>`
            }
          }
        }
        return html
      },
    },
    xAxis: {
      type: 'time',
      axisLine: { lineStyle: { color: gridColor } },
      axisLabel: { color: textColor, fontSize: 11 },
      splitLine: { show: false },
    },
    yAxis: {
      type: 'value',
      name: 'ms',
      nameTextStyle: { color: textColor, fontSize: 11 },
      axisLabel: { color: textColor, fontSize: 11 },
      splitLine: { lineStyle: { color: gridColor } },
    },
    dataZoom: [
      { type: 'inside', throttle: 50 },
      {
        type: 'slider',
        height: 18,
        bottom: 6,
        borderColor: gridColor,
        textStyle: { color: textColor },
      },
    ],
    series,
  }
})

function onClick(params: any) {
  const raw = params?.data?.rawPoint as ICMPPoint | undefined
  if (raw) {
    emit('select-point', raw)
  }
}
</script>

<style scoped>
.smoke-legend {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 14px;
  font-size: 11px;
  color: var(--hn-text-muted);
  margin-bottom: 6px;
}
.swatch {
  display: inline-block;
  width: 9px;
  height: 9px;
  border-radius: 2px;
  margin-right: 4px;
  vertical-align: middle;
}
.smoke-note {
  margin-left: auto;
  color: var(--hn-text-dim);
}
</style>
