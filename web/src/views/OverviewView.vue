<template>
  <div class="stack-12" v-loading="loading && !overview">
    <!-- Top KPI bar -->
    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">当前网络状态</div>
        <div class="kpi-value" :style="{ color: statusColor }">
          <span class="status-dot" :class="kpis?.status_code || 'pending'" style="margin-right: 6px" />
          {{ kpis?.status || '加载中' }}
        </div>
        <div class="kpi-sub">活跃探测目标 {{ kpis?.active_targets ?? 0 }} / {{ kpis?.total_targets ?? 0 }}</div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label">网络健康评分</div>
        <div class="kpi-value">
          {{ overview?.health_score?.data_sufficient && overview.health_score.score !== null ? overview.health_score.score.toFixed(1) : '数据不足' }}
        </div>
        <div class="kpi-sub">等级：{{ overview?.health_score?.grade || '采集中' }}</div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label">综合可用率</div>
        <div class="kpi-value">{{ fmtPct(kpis?.availability) }}</div>
        <div class="kpi-sub">有效周期样本 {{ kpis?.sample_cycles ?? 0 }} 次</div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label">平均 / P95 时延</div>
        <div class="kpi-value">{{ fmtMs(kpis?.avg_rtt) }}</div>
        <div class="kpi-sub mono">P95: {{ fmtMs(kpis?.p95_rtt) }}</div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label">综合丢包率</div>
        <div class="kpi-value" :style="{ color: (kpis?.loss_rate ?? 0) > 2 ? 'var(--hn-err)' : '' }">
          {{ fmtPct(kpis?.loss_rate) }}
        </div>
        <div class="kpi-sub">平均抖动 {{ fmtMs(kpis?.avg_jitter, 2) }}</div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label">今日故障 / 累计中断</div>
        <div class="kpi-value">{{ kpis?.today_incidents ?? 0 }} 次</div>
        <div class="kpi-sub">累计 {{ formatDuration(kpis?.today_outage_sec ?? 0) }}</div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label">WAN 实时上下行</div>
        <div class="kpi-value" style="font-size: 16px; color: var(--hn-text-dim)">待接入 SNMP</div>
        <div class="kpi-sub">阶段三 SNMP / 测速模块提供</div>
      </div>
    </div>

    <!-- Explainable Health Score Card -->
    <HealthScoreCard :report="overview?.health_score || null" />

    <!-- Core Trend + SmokePing Preview -->
    <div class="grid-2">
      <div class="panel">
        <div class="panel-header">
          <div>
            <div class="panel-title">网络质量趋势（平均时延 / P95 / 丢包率）</div>
            <div class="panel-subtitle">基于真实采集样本的窗口精确统计（非简单平均百分位）</div>
          </div>
          <el-button size="small" @click="loadData">刷新</el-button>
        </div>
        <EChartBox v-if="overview?.trend?.length" :option="trendOption" height="270px" />
        <el-empty v-else description="当前时间段暂无足够探测数据，请稍候数秒或检查已启用目标" :image-size="60" />
      </div>

      <div class="panel">
        <div class="panel-header">
          <div>
            <div class="panel-title">核心节点 SmokePing 延迟分布预览</div>
            <div class="panel-subtitle">
              {{ featuredTarget ? `${featuredTarget.name} (${featuredTarget.address})` : '请启用至少一个 ICMP 目标' }}
            </div>
          </div>
          <el-select v-model="featuredTargetId" size="small" style="width: 190px" @change="loadFeaturedSmokePing">
            <el-option v-for="t in icmpTargets" :key="t.id" :label="t.name" :value="t.id" />
          </el-select>
        </div>
        <SmokePingChart v-if="featuredPoints.length" :points="featuredPoints" height="250px" />
        <el-empty v-else description="等待该节点产生 ICMP 探测周期数据..." :image-size="60" />
      </div>
    </div>

    <!-- Calendar Network Quality Heatmap (Date x Hour) -->
    <HeatmapCalendar :default-days="14" :targets="icmpTargets" />

    <!-- Comparison Tables: Domestic vs Intl, IPv4 vs IPv6, DNS Ranking -->
    <div class="grid-3">
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">内网 / 国内 / 国际质量对比</div>
        </div>
        <el-table :data="overview?.region_comparison || []" size="small" stripe>
          <el-table-column prop="label" label="区域" min-width="86" />
          <el-table-column label="均延" min-width="76">
            <template #default="{ row }"><span class="mono">{{ fmtMs(row.avg_rtt) }}</span></template>
          </el-table-column>
          <el-table-column label="P95" min-width="76">
            <template #default="{ row }"><span class="mono">{{ fmtMs(row.p95_rtt) }}</span></template>
          </el-table-column>
          <el-table-column label="丢包" min-width="64">
            <template #default="{ row }"><span class="mono">{{ fmtPct(row.loss_rate, 1) }}</span></template>
          </el-table-column>
        </el-table>
      </div>

      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">IPv4 / IPv6 质量对比</div>
        </div>
        <el-table :data="overview?.ip_version_comparison || []" size="small" stripe>
          <el-table-column prop="label" label="协议" width="70" />
          <el-table-column prop="sample_cycles" label="周期" width="60" />
          <el-table-column label="均延" min-width="74">
            <template #default="{ row }"><span class="mono">{{ fmtMs(row.avg_rtt) }}</span></template>
          </el-table-column>
          <el-table-column label="抖动" min-width="70">
            <template #default="{ row }"><span class="mono">{{ fmtMs(row.avg_jitter, 2) }}</span></template>
          </el-table-column>
          <el-table-column label="丢包" min-width="64">
            <template #default="{ row }"><span class="mono">{{ fmtPct(row.loss_rate, 1) }}</span></template>
          </el-table-column>
        </el-table>
      </div>

      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">DNS 响应时间排行</div>
        </div>
        <el-table :data="overview?.dns_ranking || []" size="small" stripe>
          <el-table-column prop="name" label="DNS 目标" min-width="110" show-overflow-tooltip />
          <el-table-column prop="protocol" label="协议" width="58">
            <template #default="{ row }"><span class="mono">{{ (row.protocol || '').toUpperCase() }}</span></template>
          </el-table-column>
          <el-table-column label="均耗" width="74">
            <template #default="{ row }"><span class="mono">{{ fmtMs(row.avg_ms) }}</span></template>
          </el-table-column>
          <el-table-column label="成功率" width="68">
            <template #default="{ row }"><span class="mono">{{ fmtPct(row.success_rate, 0) }}</span></template>
          </el-table-column>
        </el-table>
      </div>
    </div>

    <!-- Three-ISP comparison (if carrier targets configured) -->
    <div class="panel">
      <div class="panel-header">
        <div>
          <div class="panel-title">三大运营商 / 接入省网质量对比</div>
          <div class="panel-subtitle">按「国内电信 / 国内移动 / 国内联通 / 运营商接入网 / 运营商省网」分组对比跨网时延与丢包</div>
        </div>
        <el-button size="small" link type="primary" @click="$router.push('/targets')">管理运营商目标 →</el-button>
      </div>
      <el-table v-if="overview?.isp_comparison?.length" :data="overview.isp_comparison" size="small" stripe>
        <el-table-column prop="label" label="运营商分组" width="140" />
        <el-table-column prop="sample_cycles" label="探测周期" width="90" />
        <el-table-column label="可用率" width="100">
          <template #default="{ row }"><span class="mono">{{ fmtPct(row.availability) }}</span></template>
        </el-table-column>
        <el-table-column label="平均时延" width="100">
          <template #default="{ row }"><span class="mono">{{ fmtMs(row.avg_rtt) }}</span></template>
        </el-table-column>
        <el-table-column label="P95 时延" width="100">
          <template #default="{ row }"><span class="mono">{{ fmtMs(row.p95_rtt) }}</span></template>
        </el-table-column>
        <el-table-column label="平均抖动" width="100">
          <template #default="{ row }"><span class="mono">{{ fmtMs(row.avg_jitter, 2) }}</span></template>
        </el-table-column>
        <el-table-column label="丢包率" width="90">
          <template #default="{ row }"><span class="mono">{{ fmtPct(row.loss_rate, 2) }}</span></template>
        </el-table-column>
      </el-table>
      <div v-else class="panel-subtitle" style="padding: 8px 0">
        当前尚未启用分组为「国内电信 / 国内移动 / 国内联通 / 运营商接入网 / 运营商省网」的监测目标。在「探测目标」页添加对应目标后将自动展示跨网对比数据。
      </div>
    </div>

    <!-- Recent Incidents Timeline -->
    <div class="panel">
      <div class="panel-header">
        <div>
          <div class="panel-title">最近异常事件时间线</div>
          <div class="panel-subtitle">单一网站不可达独立归类，不误判为家庭宽带中断</div>
        </div>
        <el-button size="small" link type="primary" @click="$router.push('/incidents')">查看全部故障 →</el-button>
      </div>
      <el-table v-if="overview?.recent_incidents?.length" :data="overview.recent_incidents" size="small" stripe>
        <el-table-column prop="event_code" label="事件编号" width="160">
          <template #default="{ row }"><span class="mono">{{ row.event_code }}</span></template>
        </el-table-column>
        <el-table-column label="状态" width="84">
          <template #default="{ row }">
            <el-tag :type="row.status === 'open' ? 'danger' : 'success'" size="small">
              {{ row.status === 'open' ? '进行中' : '已恢复' }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="likely_layer" label="疑似层级" width="180" />
        <el-table-column prop="title" label="事件摘要" min-width="220" show-overflow-tooltip />
        <el-table-column label="开始时间" width="160">
          <template #default="{ row }"><span class="mono">{{ formatTime(row.started_at) }}</span></template>
        </el-table-column>
        <el-table-column label="持续时长" width="100">
          <template #default="{ row }">{{ formatDuration(row.duration_sec) }}</template>
        </el-table-column>
      </el-table>
      <el-empty v-else description="当前周期内未检测到故障事件，网络运行平稳" :image-size="54" />
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import type { EChartsOption } from 'echarts'
import { api, fmtMs, fmtPct, formatDuration, formatTime } from '@/api/client'
import { useAppStore } from '@/stores/app'
import EChartBox from '@/components/EChartBox.vue'
import SmokePingChart, { type ICMPPoint } from '@/components/SmokePingChart.vue'
import HealthScoreCard, { type HealthReport } from '@/components/HealthScoreCard.vue'
import HeatmapCalendar from '@/components/HeatmapCalendar.vue'

const app = useAppStore()
const loading = ref(false)
const overview = ref<{
  health_score: HealthReport
  kpis: any
  trend: Array<{ ts: number; avg_rtt: number | null; p95_rtt: number | null; loss_rate: number }>
  region_comparison: any[]
  isp_comparison: any[]
  ip_version_comparison: any[]
  dns_ranking: any[]
  recent_incidents: any[]
} | null>(null)

const icmpTargets = ref<any[]>([])
const featuredTargetId = ref<number | null>(null)
const featuredPoints = ref<ICMPPoint[]>([])

const kpis = computed(() => overview.value?.kpis)
const featuredTarget = computed(() => icmpTargets.value.find((t) => t.id === featuredTargetId.value))

const statusColor = computed(() => {
  const c = kpis.value?.status_code
  if (c === 'healthy') return 'var(--hn-ok)'
  if (c === 'degraded') return 'var(--hn-warn)'
  if (c === 'critical') return 'var(--hn-err)'
  return 'var(--hn-text-muted)'
})

const trendOption = computed<EChartsOption>(() => {
  const isDark = app.dark
  const textColor = isDark ? '#9da7b3' : '#475569'
  const gridColor = isDark ? 'rgba(118,131,144,0.18)' : 'rgba(148,163,184,0.28)'
  const pts = overview.value?.trend || []
  return {
    animation: false,
    grid: { top: 28, left: 50, right: 48, bottom: 28 },
    legend: { top: 0, textStyle: { color: textColor, fontSize: 11 } },
    tooltip: {
      trigger: 'axis',
      backgroundColor: isDark ? '#1b222c' : '#fff',
      borderColor: isDark ? '#263040' : '#e2e8f0',
      textStyle: { color: isDark ? '#e6edf3' : '#0f172a', fontSize: 12 },
    },
    xAxis: {
      type: 'time',
      axisLabel: { color: textColor, fontSize: 11 },
      axisLine: { lineStyle: { color: gridColor } },
    },
    yAxis: [
      {
        type: 'value',
        name: 'ms',
        nameTextStyle: { color: textColor },
        axisLabel: { color: textColor, fontSize: 11 },
        splitLine: { lineStyle: { color: gridColor } },
      },
      {
        type: 'value',
        name: '丢包%',
        min: 0,
        max: 100,
        nameTextStyle: { color: textColor },
        axisLabel: { color: textColor, fontSize: 11 },
        splitLine: { show: false },
      },
    ],
    series: [
      {
        name: '平均时延 (ms)',
        type: 'line',
        showSymbol: false,
        lineStyle: { width: 2, color: '#3b82f6' },
        data: pts.map((p) => [p.ts, p.avg_rtt]),
      },
      {
        name: 'P95 时延 (ms)',
        type: 'line',
        showSymbol: false,
        lineStyle: { width: 1.4, color: '#f59e0b', type: 'dashed' },
        data: pts.map((p) => [p.ts, p.p95_rtt]),
      },
      {
        name: '丢包率 (%)',
        type: 'bar',
        yAxisIndex: 1,
        barMaxWidth: 8,
        itemStyle: { color: 'rgba(239, 68, 68, 0.65)' },
        data: pts.map((p) => [p.ts, p.loss_rate]),
      },
    ],
  }
})

async function loadData() {
  loading.value = true
  try {
    const [ov, tgRes] = await Promise.all([
      api.get<any>(`/api/v1/overview?${app.rangeQuery}`),
      api.get<{ targets: any[] }>('/api/v1/targets?probe_type=icmp&enabled=true'),
    ])
    overview.value = ov
    icmpTargets.value = tgRes.targets || []
    if (!featuredTargetId.value && icmpTargets.value.length > 0) {
      // Pick first non-gateway core target if available, else first target
      const pref = icmpTargets.value.find((t) => t.group_name !== '家庭路由器') || icmpTargets.value[0]
      featuredTargetId.value = pref.id
    }
    await loadFeaturedSmokePing()
  } finally {
    loading.value = false
  }
}

async function loadFeaturedSmokePing() {
  if (!featuredTargetId.value) {
    featuredPoints.value = []
    return
  }
  const res = await api.get<{ series: Record<string, ICMPPoint[]> }>(
    `/api/v1/metrics/icmp?target_id=${featuredTargetId.value}&${app.rangeQuery}`
  )
  featuredPoints.value = res.series?.[String(featuredTargetId.value)] || []
}

let refreshTimer: number | null = null
let sseDebounce: number | null = null
onMounted(() => {
  loadData()
  refreshTimer = window.setInterval(loadData, 15000)
})

onBeforeUnmount(() => {
  if (refreshTimer) clearInterval(refreshTimer)
  if (sseDebounce) clearTimeout(sseDebounce)
})

watch(() => app.rangeQuery, loadData)
watch(() => app.liveTick, () => {
  if (sseDebounce) return
  sseDebounce = window.setTimeout(() => {
    sseDebounce = null
    loadData()
  }, 4000)
})
</script>
