<template>
  <div class="stack-12">
    <div class="panel">
      <div class="panel-header" style="margin-bottom: 0">
        <div style="display: flex; align-items: center; gap: 10px">
          <span class="panel-title">HTTP / HTTPS 分阶段应用体验监测</span>
          <el-select v-model="selectedId" clearable placeholder="全部 HTTP/HTTPS 目标" size="small" style="width: 240px" @change="load">
            <el-option v-for="t in httpTargets" :key="t.id" :label="t.name" :value="t.id" />
          </el-select>
        </div>
        <el-button size="small" type="primary" @click="load">刷新</el-button>
      </div>
    </div>

    <!-- Average stage KPIs -->
    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">DNS 解析均耗</div>
        <div class="kpi-value">{{ fmtMs(avgStages.dns_ms) }}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">TCP 建连均耗</div>
        <div class="kpi-value">{{ fmtMs(avgStages.tcp_ms) }}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">TLS 握手均耗</div>
        <div class="kpi-value">{{ fmtMs(avgStages.tls_ms) }}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">TTFB 首字节均耗</div>
        <div class="kpi-value">{{ fmtMs(avgStages.ttfb_ms) }}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">内容下载均耗</div>
        <div class="kpi-value">{{ fmtMs(avgStages.download_ms) }}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">总请求均耗</div>
        <div class="kpi-value">{{ fmtMs(avgStages.total_ms) }}</div>
      </div>
    </div>

    <!-- Stage timing waterfall chart -->
    <div class="panel">
      <div class="panel-header">
        <div>
          <div class="panel-title">最近 HTTP/HTTPS 请求分阶段耗时瀑布图</div>
          <div class="panel-subtitle">展示最近 15 次真实请求的 DNS / TCP / TLS / TTFB / Download 耗时拆解</div>
        </div>
      </div>
      <EChartBox v-if="recentWaterfall.length" :option="waterfallOption" height="320px" />
      <el-empty v-else description="暂无 HTTP/HTTPS 探测记录" :image-size="60" />
    </div>

    <!-- Detailed records -->
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">HTTP/HTTPS 探测历史明细</div>
      </div>
      <el-table :data="records.slice(-80).reverse()" size="small" stripe max-height="360">
        <el-table-column label="时间" width="152">
          <template #default="{ row }"><span class="mono">{{ formatTime(row.ts) }}</span></template>
        </el-table-column>
        <el-table-column prop="url" label="URL" min-width="180" show-overflow-tooltip>
          <template #default="{ row }"><span class="mono">{{ row.url }}</span></template>
        </el-table-column>
        <el-table-column prop="resolved_ip" label="解析 IP" width="130">
          <template #default="{ row }"><span class="mono">{{ row.resolved_ip || '-' }}</span></template>
        </el-table-column>
        <el-table-column label="状态码" width="84">
          <template #default="{ row }">
            <el-tag :type="row.success ? 'success' : 'danger'" size="small">{{ row.status_code || row.error_category }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="DNS/TCP/TLS" width="145">
          <template #default="{ row }">
            <span class="mono">{{ row.dns_ms.toFixed(0) }}/{{ row.tcp_ms.toFixed(0) }}/{{ row.tls_ms.toFixed(0) }}</span>
          </template>
        </el-table-column>
        <el-table-column label="TTFB / 总耗时" width="130">
          <template #default="{ row }">
            <span class="mono">{{ row.ttfb_ms.toFixed(0) }} / {{ row.total_ms.toFixed(0) }} ms</span>
          </template>
        </el-table-column>
        <el-table-column label="证书剩余" width="90">
          <template #default="{ row }">
            <el-tag v-if="row.tls_cert_days_left >= 0" :type="row.tls_cert_days_left < 15 ? 'danger' : row.tls_cert_days_left < 30 ? 'warning' : 'success'" size="small">
              {{ row.tls_cert_days_left }} 天
            </el-tag>
            <span v-else class="panel-subtitle">-</span>
          </template>
        </el-table-column>
        <el-table-column label="大小" width="84">
          <template #default="{ row }"><span class="mono">{{ (row.content_bytes / 1024).toFixed(1) }} KB</span></template>
        </el-table-column>
      </el-table>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import type { EChartsOption } from 'echarts'
import { api, fmtMs, formatShortTime, formatTime } from '@/api/client'
import { useAppStore } from '@/stores/app'
import EChartBox from '@/components/EChartBox.vue'

const app = useAppStore()
const httpTargets = ref<any[]>([])
const selectedId = ref<number | null>(null)
const records = ref<any[]>([])
const avgStages = ref<Record<string, number>>({})

const recentWaterfall = computed(() => records.value.slice(-15))

const waterfallOption = computed<EChartsOption>(() => {
  const isDark = app.dark
  const textColor = isDark ? '#95a7be' : '#475569'
  const gridColor = isDark ? 'rgba(148,168,198,0.13)' : 'rgba(100,116,139,0.2)'
  const list = recentWaterfall.value
  const labels = list.map((r) => {
    let host = r.url
    try { host = new URL(r.url).host } catch {}
    return `${formatShortTime(r.ts)} ${host}`
  })

  return {
    animation: false,
    tooltip: {
      trigger: 'axis',
      axisPointer: { type: 'shadow' },
      backgroundColor: isDark ? '#141c2a' : '#ffffff',
      borderColor: isDark ? '#2c3c54' : '#cbd5e1',
      textStyle: { color: isDark ? '#eef3f9' : '#0c1421', fontSize: 12.5 },
    },
    legend: { top: 0, textStyle: { color: textColor, fontSize: 12 } },
    grid: { top: 30, left: 175, right: 42, bottom: 26 },
    xAxis: {
      type: 'value',
      name: 'ms',
      nameTextStyle: { color: textColor, fontSize: 11.5 },
      axisLabel: { color: textColor, fontSize: 11.5 },
      splitLine: { lineStyle: { color: gridColor } },
    },
    yAxis: {
      type: 'category',
      data: labels,
      axisLabel: { color: textColor, fontSize: 11.5 },
      axisLine: { lineStyle: { color: gridColor } },
    },
    series: [
      { name: 'DNS', type: 'bar', stack: 'total', itemStyle: { color: '#38bdf8' }, data: list.map((r) => r.dns_ms) },
      { name: 'TCP', type: 'bar', stack: 'total', itemStyle: { color: '#06b6d4' }, data: list.map((r) => r.tcp_ms) },
      { name: 'TLS', type: 'bar', stack: 'total', itemStyle: { color: '#8b5cf6' }, data: list.map((r) => r.tls_ms) },
      { name: 'TTFB', type: 'bar', stack: 'total', itemStyle: { color: '#f59e0b' }, data: list.map((r) => r.ttfb_ms) },
      { name: '下载', type: 'bar', stack: 'total', itemStyle: { color: '#10b981' }, data: list.map((r) => r.download_ms) },
    ],
  }
})

async function load() {
  const tgRes = await api.get<{ targets: any[] }>('/api/v1/targets?probe_type=http')
  httpTargets.value = tgRes.targets || []
  const q = selectedId.value ? `target_id=${selectedId.value}&${app.rangeQuery}` : app.rangeQuery
  const res = await api.get<any>(`/api/v1/metrics/http?${q}`)
  records.value = res.records || []
  avgStages.value = res.avg_stages || {}
}

onMounted(load)
watch(() => app.rangeQuery, load)
</script>
