<template>
  <div class="stack-12" v-loading="loading && !overview">
    <!-- Top Architectural Telemetry Strip (Unified hairline-subdivided KPI band) -->
    <section class="telemetry-strip cols-7" aria-label="关键运行指标">
      <div class="telemetry-cell" :class="statusAccent">
        <div class="kpi-label">当前网络状态</div>
        <div class="kpi-value" :style="{ color: statusColor }">
          <span class="status-dot" :class="kpis?.status_code || 'pending'" />
          <span>{{ kpis?.status || '加载中' }}</span>
        </div>
        <div class="kpi-sub">活跃目标 {{ kpis?.active_targets ?? 0 }} / {{ kpis?.total_targets ?? 0 }}</div>
      </div>

      <div class="telemetry-cell" :class="scoreAccent">
        <div class="kpi-label">网络健康评分</div>
        <div class="kpi-value">
          {{ overview?.health_score?.data_sufficient && overview.health_score.score !== null ? overview.health_score.score.toFixed(1) : '数据不足' }}
        </div>
        <div class="kpi-sub">等级：{{ overview?.health_score?.grade || '采集中' }}</div>
      </div>

      <div class="telemetry-cell accent-cyan">
        <div class="kpi-label">综合可用率</div>
        <div class="kpi-value">{{ fmtPct(kpis?.availability) }}</div>
        <div class="kpi-sub">有效周期样本 {{ kpis?.sample_cycles ?? 0 }} 次</div>
      </div>

      <div class="telemetry-cell">
        <div class="kpi-label">平均 / P95 时延</div>
        <div class="kpi-value">{{ fmtMs(kpis?.avg_rtt) }}</div>
        <div class="kpi-sub mono">P95 {{ fmtMs(kpis?.p95_rtt) }}</div>
      </div>

      <div class="telemetry-cell" :class="(kpis?.loss_rate ?? 0) > 2 ? 'accent-err' : ''">
        <div class="kpi-label">综合丢包率</div>
        <div class="kpi-value" :style="{ color: (kpis?.loss_rate ?? 0) > 2 ? 'var(--hn-err)' : '' }">
          {{ fmtPct(kpis?.loss_rate) }}
        </div>
        <div class="kpi-sub">平均抖动 {{ fmtMs(kpis?.avg_jitter, 2) }}</div>
      </div>

      <div class="telemetry-cell" :class="(kpis?.today_incidents ?? 0) > 0 ? 'accent-warn' : ''">
        <div class="kpi-label">今日故障 / 累计中断</div>
        <div class="kpi-value">{{ kpis?.today_incidents ?? 0 }} 次</div>
        <div class="kpi-sub">累计 {{ formatDuration(kpis?.today_outage_sec ?? 0) }}</div>
      </div>

      <div class="telemetry-cell" :class="kpis?.wan_download_mbps != null ? 'accent-cyan' : 'accent-dim'">
        <div class="kpi-label">WAN 实时上下行</div>
        <div v-if="kpis?.wan_download_mbps != null" class="kpi-value kpi-value-md">
          ↓ {{ Number(kpis.wan_download_mbps).toFixed(1) }} / ↑ {{ Number(kpis.wan_upload_mbps ?? 0).toFixed(1) }}
        </div>
        <div v-else class="kpi-value kpi-value-md" style="color: var(--hn-text-dim)">未配置 SNMP</div>
        <div class="kpi-sub">
          {{ kpis?.wan_download_mbps != null ? '单位 Mbps · 64 位 SNMP 采集' : '可在「网络设备」接入路由器' }}
        </div>
      </div>
    </section>

    <!-- Authenticated Full Dashboard: Core Trend + SmokePing Preview -->
    <template v-if="app.authenticated">
      <div class="grid-2">
        <section class="panel">
          <div class="panel-header">
            <div>
              <div class="panel-title">网络质量趋势（平均时延 / P95 / 丢包率）</div>
              <div class="panel-subtitle">基于窗口内原始回包样本精确计算（非周期百分位求平均）</div>
            </div>
            <el-button size="small" @click="loadData">刷新</el-button>
          </div>
          <EChartBox v-if="overview?.trend?.length" :option="trendOption" height="275px" />
          <el-empty v-else description="当前时间段暂无足够探测数据，请稍候数秒或检查已启用目标" :image-size="56" />
        </section>

        <section class="panel">
          <div class="panel-header">
            <div>
              <div class="panel-title">核心节点 SmokePing 延迟分布预览</div>
              <div class="panel-subtitle">
                {{ featuredTarget ? `${featuredTarget.name} (${featuredTarget.address})` : '请启用至少一个 ICMP 目标' }}
              </div>
            </div>
            <el-select
              v-model="featuredTargetId"
              size="small"
              style="width: 196px"
              @change="loadFeaturedSmokePing"
            >
              <el-option v-for="t in icmpTargets" :key="t.id" :label="t.name" :value="t.id" />
            </el-select>
          </div>
          <SmokePingChart v-if="featuredPoints.length" :points="featuredPoints" height="252px" />
          <el-empty v-else description="等待该节点产生 ICMP 探测周期数据..." :image-size="56" />
        </section>
      </div>
    </template>

    <!-- Explainable Health Score Card (Visible both publicly and when authenticated) -->
    <HealthScoreCard :report="overview?.health_score || null" />

    <!-- Public Guest Mode Notice -->
    <section v-if="!app.authenticated" class="panel guest-banner" aria-label="登录查看更多监测细节">
      <div class="guest-banner-copy">
        <div class="panel-title">当前为公开只读总览视图</div>
        <div class="panel-subtitle">
          已展示实时网络状态、关键质量指标及可解释健康评分维度拆解。登录后可查看 SmokePing 延迟分布、质量日历热力图、DNS/HTTP 瀑布图、MTR 路由追踪、故障现场取证与告警设置。
        </div>
      </div>
      <div class="toolbar-group">
        <el-button size="small" @click="loadData">刷新数据</el-button>
        <el-button size="small" type="primary" @click="$router.push('/login')">登录完整控制台</el-button>
      </div>
    </section>

    <template v-if="app.authenticated">
    <!-- WAN Traffic Chart (shown automatically when SNMP WAN samples exist) -->
    <section v-if="overview?.wan_traffic?.length" class="panel">
      <div class="panel-header">
        <div>
          <div class="panel-title">路由器 WAN 口实时上下行流量（SNMP 64 位计数器）</div>
          <div class="panel-subtitle">单位 Mbps，用于关联识别上传/下载满载引发的 Bufferbloat 延迟升高</div>
        </div>
        <el-button size="small" link type="primary" @click="$router.push('/devices')">查看设备与接口 →</el-button>
      </div>
      <EChartBox :option="wanTrafficOption" height="220px" />
    </section>

    <!-- Calendar Network Quality Heatmap (Date x Hour) -->
    <HeatmapCalendar :default-days="14" :targets="icmpTargets" />

    <!-- Comparison Tables: Domestic vs Intl, IPv4 vs IPv6, DNS Ranking -->
    <div class="grid-3">
      <section class="panel">
        <div class="panel-header">
          <div class="panel-title">内网 / 国内 / 国际质量对比</div>
        </div>
        <div class="table-scroll">
          <el-table :data="overview?.region_comparison || []" size="small" stripe>
            <el-table-column prop="label" label="区域" min-width="88" />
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
      </section>

      <section class="panel">
        <div class="panel-header">
          <div class="panel-title">IPv4 / IPv6 质量对比</div>
        </div>
        <div class="table-scroll">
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
      </section>

      <section class="panel">
        <div class="panel-header">
          <div class="panel-title">DNS 响应时间排行</div>
        </div>
        <div class="table-scroll">
          <el-table :data="overview?.dns_ranking || []" size="small" stripe>
            <el-table-column prop="name" label="DNS 目标" min-width="112" show-overflow-tooltip />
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
      </section>
    </div>

    <!-- Three-ISP comparison -->
    <section class="panel">
      <div class="panel-header">
        <div>
          <div class="panel-title">三大运营商 / 接入省网质量对比</div>
          <div class="panel-subtitle">按国内电信、国内移动、国内联通、运营商接入网与省网分组对比跨网时延与丢包</div>
        </div>
        <el-button size="small" link type="primary" @click="$router.push('/targets')">管理运营商目标 →</el-button>
      </div>
      <div v-if="overview?.isp_comparison?.length" class="table-scroll">
        <el-table :data="overview.isp_comparison" size="small" stripe>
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
      </div>
      <div v-else class="panel-subtitle" style="padding: 6px 0">
        当前尚未启用运营商分组监测目标。在「探测目标」页添加电信、移动、联通或省网节点后将自动展示跨网对比数据。
      </div>
    </section>

    <!-- Recent Incidents Timeline -->
    <section class="panel">
      <div class="panel-header">
        <div>
          <div class="panel-title">最近异常事件时间线</div>
          <div class="panel-subtitle">单一网站不可达独立归类，不误判为家庭宽带中断</div>
        </div>
        <el-button size="small" link type="primary" @click="$router.push('/incidents')">查看全部故障 →</el-button>
      </div>
      <div v-if="overview?.recent_incidents?.length" class="table-scroll">
        <el-table :data="overview.recent_incidents" size="small" stripe>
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
      </div>
      <el-empty v-else description="当前周期内未检测到故障事件，网络运行平稳" :image-size="52" />
    </section>
    </template>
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
  wan_traffic?: Array<{ ts: number; rx_mbps: number; tx_mbps: number }>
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

const statusAccent = computed(() => {
  const c = kpis.value?.status_code
  if (c === 'healthy') return 'accent-ok'
  if (c === 'degraded') return 'accent-warn'
  if (c === 'critical') return 'accent-err'
  return 'accent-dim'
})

const scoreAccent = computed(() => {
  const hs = overview.value?.health_score
  if (!hs?.data_sufficient || hs.score === null) return 'accent-dim'
  if (hs.score >= 90) return 'accent-ok'
  if (hs.score >= 70) return 'accent-warn'
  return 'accent-err'
})

const trendOption = computed<EChartsOption>(() => {
  const isDark = app.dark
  const textColor = isDark ? '#95a7be' : '#475569'
  const gridColor = isDark ? 'rgba(148,168,198,0.13)' : 'rgba(100,116,139,0.2)'
  const primaryLine = isDark ? '#22d3ee' : '#0891b2'
  const pts = overview.value?.trend || []
  return {
    animation: false,
    grid: { top: 52, left: 46, right: 44, bottom: 26 },
    legend: {
      top: 0,
      left: 'center',
      itemWidth: 12,
      itemHeight: 8,
      itemGap: 12,
      textStyle: { color: textColor, fontSize: 11.5 },
    },
    tooltip: {
      trigger: 'axis',
      backgroundColor: isDark ? '#141c2a' : '#ffffff',
      borderColor: isDark ? '#2c3c54' : '#cbd5e1',
      borderWidth: 1,
      textStyle: { color: isDark ? '#eef3f9' : '#0c1421', fontSize: 12.5 },
    },
    xAxis: {
      type: 'time',
      axisLabel: { color: textColor, fontSize: 11.5 },
      axisLine: { lineStyle: { color: gridColor } },
      axisTick: { lineStyle: { color: gridColor } },
    },
    yAxis: [
      {
        type: 'value',
        name: 'ms',
        nameTextStyle: { color: textColor, fontSize: 11.5 },
        axisLabel: { color: textColor, fontSize: 11.5 },
        splitLine: { lineStyle: { color: gridColor } },
      },
      {
        type: 'value',
        name: '丢包%',
        min: 0,
        max: 100,
        nameTextStyle: { color: textColor, fontSize: 11.5 },
        axisLabel: { color: textColor, fontSize: 11.5 },
        splitLine: { show: false },
      },
    ],
    series: [
      {
        name: '平均时延 (ms)',
        type: 'line',
        showSymbol: false,
        smooth: 0.15,
        lineStyle: { width: 2, color: primaryLine },
        itemStyle: { color: primaryLine },
        areaStyle: {
          color: {
            type: 'linear',
            x: 0,
            y: 0,
            x2: 0,
            y2: 1,
            colorStops: [
              { offset: 0, color: isDark ? 'rgba(34, 211, 238, 0.16)' : 'rgba(8, 145, 178, 0.14)' },
              { offset: 1, color: 'rgba(34, 211, 238, 0)' },
            ],
          },
        },
        data: pts.map((p) => [p.ts, p.avg_rtt]),
      },
      {
        name: 'P95 时延 (ms)',
        type: 'line',
        showSymbol: false,
        lineStyle: { width: 1.5, color: '#f59e0b', type: 'dashed' },
        itemStyle: { color: '#f59e0b' },
        data: pts.map((p) => [p.ts, p.p95_rtt]),
      },
      {
        name: '丢包率 (%)',
        type: 'bar',
        yAxisIndex: 1,
        barMaxWidth: 8,
        itemStyle: { color: 'rgba(244, 63, 94, 0.72)', borderRadius: [2, 2, 0, 0] },
        data: pts.map((p) => [p.ts, p.loss_rate]),
      },
    ],
  }
})

const wanTrafficOption = computed<EChartsOption>(() => {
  const isDark = app.dark
  const textColor = isDark ? '#95a7be' : '#475569'
  const gridColor = isDark ? 'rgba(148,168,198,0.13)' : 'rgba(100,116,139,0.2)'
  const primary = isDark ? '#22d3ee' : '#0891b2'
  const pts = overview.value?.wan_traffic || []
  return {
    animation: false,
    grid: { top: 42, left: 48, right: 20, bottom: 26 },
    legend: { top: 0, left: 'center', textStyle: { color: textColor, fontSize: 12 } },
    tooltip: {
      trigger: 'axis',
      backgroundColor: isDark ? '#141c2a' : '#ffffff',
      borderColor: isDark ? '#2c3c54' : '#cbd5e1',
      textStyle: { color: isDark ? '#eef3f9' : '#0c1421', fontSize: 12.5 },
    },
    xAxis: { type: 'time', axisLabel: { color: textColor, fontSize: 11 }, axisLine: { lineStyle: { color: gridColor } } },
    yAxis: { type: 'value', name: 'Mbps', nameTextStyle: { color: textColor }, axisLabel: { color: textColor, fontSize: 11 }, splitLine: { lineStyle: { color: gridColor } } },
    series: [
      { name: 'WAN 下行 (Mbps)', type: 'line', showSymbol: false, lineStyle: { width: 2, color: primary }, itemStyle: { color: primary }, areaStyle: { color: isDark ? 'rgba(34,211,238,0.12)' : 'rgba(8,145,178,0.12)' }, data: pts.map((p) => [p.ts, p.rx_mbps]) },
      { name: 'WAN 上行 (Mbps)', type: 'line', showSymbol: false, lineStyle: { width: 1.8, color: '#10b981' }, itemStyle: { color: '#10b981' }, data: pts.map((p) => [p.ts, p.tx_mbps]) },
    ],
  }
})

async function loadData() {
  loading.value = true
  try {
    if (!app.authenticated) {
      const pub = await api.get<any>(`/api/v1/public/overview?${app.rangeQuery}`)
      overview.value = pub
      icmpTargets.value = []
      featuredPoints.value = []
      return
    }
    const [ov, tgRes] = await Promise.all([
      api.get<any>(`/api/v1/overview?${app.rangeQuery}`),
      api.get<{ targets: any[] }>('/api/v1/targets?probe_type=icmp&enabled=true'),
    ])
    overview.value = ov
    icmpTargets.value = tgRes.targets || []
    if (!featuredTargetId.value && icmpTargets.value.length > 0) {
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
watch(() => app.authenticated, loadData)
watch(
  () => app.liveTick,
  () => {
    if (!app.authenticated || sseDebounce) return
    sseDebounce = window.setTimeout(() => {
      sseDebounce = null
      loadData()
    }, 4000)
  }
)
</script>

<style scoped>
.guest-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
  border-color: var(--hn-accent-border);
  background: var(--hn-surface);
}

.guest-banner-copy {
  flex: 1 1 360px;
  min-width: 0;
}
</style>
