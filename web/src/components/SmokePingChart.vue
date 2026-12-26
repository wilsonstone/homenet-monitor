<template>
  <div class="smoke-wrap">
    <div class="smoke-legend">
      <span class="smoke-leg-item"><i class="swatch" style="background: #10b981" /> 0% 丢包</span>
      <span class="smoke-leg-item"><i class="swatch" style="background: #38bdf8" /> 1%~19%</span>
      <span class="smoke-leg-item"><i class="swatch" style="background: #f59e0b" /> 20%~49%</span>
      <span class="smoke-leg-item"><i class="swatch" style="background: #f43f5e" /> ≥50% / 中断</span>
      <span class="smoke-note">垂直烟雾 = 单周期 Min ~ Max 分布，实线 = 中位数</span>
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
  if (loss <= 0) return '#10b981'
  if (loss < 20) return '#38bdf8'
  if (loss < 50) return '#f59e0b'
  return '#f43f5e'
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
  const textColor = isDark ? '#95a7be' : '#475569'
  const gridColor = isDark ? 'rgba(148,168,198,0.13)' : 'rgba(100,116,139,0.2)'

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
        const width = Math.max(3, Math.min(9, api.size([1, 0])[0] * 0.52 || 5))
        return {
          type: 'rect',
          shape: {
            x: top[0] - width / 2,
            y: top[1],
            width,
            height: Math.max(2, bot[1] - top[1]),
            r: 1.5,
          },
          style: {
            fill: isDark ? 'rgba(148, 168, 198, 0.24)' : 'rgba(71, 85, 105, 0.22)',
          },
        }
      },
      data: smokeData,
    },
    {
      name: '中位数时延',
      type: 'line',
      showSymbol: true,
      symbolSize: (_val: any, params: any) => {
        const loss = params?.data?.rawPoint?.loss_rate ?? 0
        return loss > 0 ? 7 : 3.5
      },
      lineStyle: { width: 1.8, color: '#10b981' },
      connectNulls: false,
      z: 4,
      data: medianPoints,
    },
    {
      name: '完全丢包中断',
      type: 'scatter',
      symbol: 'triangle',
      symbolSize: 10,
      itemStyle: { color: '#f43f5e' },
      z: 5,
      data: fullLossMarkers,
    },
  ]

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
    grid: { top: 28, left: 50, right: 16, bottom: 48 },
    tooltip: {
      trigger: 'axis',
      backgroundColor: isDark ? '#141c2a' : '#ffffff',
      borderColor: isDark ? '#2c3c54' : '#cbd5e1',
      borderWidth: 1,
      padding: [10, 12],
      textStyle: { color: isDark ? '#eef3f9' : '#0c1421', fontSize: 12.5 },
      formatter: (params: any) => {
        const list = Array.isArray(params) ? params : [params]
        if (!list.length) return ''
        const first = list.find((x: any) => x.data?.rawPoint) || list[0]
        const raw: ICMPPoint | undefined = first?.data?.rawPoint
        const tsVal = raw?.ts ?? first?.axisValue
        let html = `<div style="font-family:var(--hn-mono);margin-bottom:5px;font-weight:600">${formatTime(tsVal)}</div>`
        if (raw) {
          html += `<div>解析 IP：<span style="font-family:var(--hn-mono)">${escapeHtml(raw.resolved_ip || '-')} (${escapeHtml(raw.ip_version)})</span></div>`
          html += `<div>收/发包：<span style="font-family:var(--hn-mono)">${raw.received}/${raw.sent}</span> · 丢包 <b style="color:${lossColor(raw.loss_rate)}">${raw.loss_rate.toFixed(1)}%</b></div>`
          if (raw.median_rtt !== null) {
            html += `<div>中位/平均：<span style="font-family:var(--hn-mono)">${raw.median_rtt.toFixed(2)} / ${(raw.avg_rtt ?? 0).toFixed(2)} ms</span></div>`
            html += `<div>最小/最大：<span style="font-family:var(--hn-mono)">${(raw.min_rtt ?? 0).toFixed(2)} ~ ${(raw.max_rtt ?? 0).toFixed(2)} ms</span> · 抖动 ${(raw.jitter ?? 0).toFixed(2)} ms</div>`
          } else if (raw.error_msg) {
            html += `<div style="color:#f43f5e">错误：${escapeHtml(raw.error_msg)}</div>`
          }
          html += `<div style="color:${textColor};font-size:11.5px;margin-top:4px">点击数据点查看每包原始 RTT</div>`
        } else {
          for (const item of list) {
            const v = Array.isArray(item.value) ? item.value[1] : item.value
            if (v !== null && v !== undefined) {
              html += `<div>${item.marker} ${escapeHtml(item.seriesName)}：<b>${Number(v).toFixed(2)} ms</b></div>`
            }
          }
        }
        return html
      },
    },
    xAxis: {
      type: 'time',
      axisLine: { lineStyle: { color: gridColor } },
      axisTick: { lineStyle: { color: gridColor } },
      axisLabel: { color: textColor, fontSize: 11.5 },
      splitLine: { show: false },
    },
    yAxis: {
      type: 'value',
      name: 'ms',
      nameTextStyle: { color: textColor, fontSize: 11.5, padding: [0, 0, 0, -8] },
      axisLabel: { color: textColor, fontSize: 11.5 },
      splitLine: { lineStyle: { color: gridColor } },
    },
    dataZoom: [
      { type: 'inside', throttle: 50 },
      {
        type: 'slider',
        height: 18,
        bottom: 6,
        borderColor: gridColor,
        fillerColor: isDark ? 'rgba(34, 211, 238, 0.14)' : 'rgba(8, 145, 178, 0.14)',
        handleStyle: { color: isDark ? '#22d3ee' : '#0891b2' },
        textStyle: { color: textColor, fontSize: 11 },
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
.smoke-wrap {
  min-width: 0;
}

.smoke-legend {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 14px;
  font-size: 12.5px;
  color: var(--hn-text-muted);
  margin-bottom: 6px;
}

.smoke-leg-item {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.swatch {
  display: inline-block;
  width: 9px;
  height: 9px;
  border-radius: 2px;
}

.smoke-note {
  margin-left: auto;
  color: var(--hn-text-dim);
}
</style>
