<template>
  <div class="stack-12">
    <!-- Controls -->
    <div class="panel">
      <div class="panel-header" style="margin-bottom: 0; flex-wrap: wrap">
        <div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap">
          <span class="panel-title">主目标 (SmokePing)</span>
          <el-select v-model="primaryId" placeholder="选择 ICMP 探测目标" style="width: 240px; max-width: 100%" @change="loadICMP">
            <el-option
              v-for="t in icmpTargets"
              :key="t.id"
              :label="`${t.name} [${t.ip_version.toUpperCase()}]`"
              :value="t.id"
            />
          </el-select>

          <span class="panel-subtitle">叠加对比目标（支持多目标 / IPv4 vs IPv6）：</span>
          <el-select
            v-model="compareIds"
            multiple
            collapse-tags
            placeholder="可选叠加对比"
            style="width: 260px; max-width: 100%"
            @change="loadICMP"
          >
            <el-option
              v-for="t in icmpTargets.filter((x) => x.id !== primaryId)"
              :key="t.id"
              :label="`${t.name} [${t.ip_version.toUpperCase()}]`"
              :value="t.id"
            />
          </el-select>
        </div>
        <el-button size="small" type="primary" @click="loadAll">刷新数据</el-button>
      </div>
    </div>

    <!-- Primary target accurate window stats -->
    <div v-if="primarySummary" class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">窗口可用率</div>
        <div class="kpi-value">{{ fmtPct(primarySummary.availability) }}</div>
        <div class="kpi-sub">成功周期 {{ primarySummary.success_cycles }}/{{ primarySummary.sample_cycles }}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">窗口丢包率</div>
        <div class="kpi-value" :style="{ color: (primarySummary.loss_rate ?? 0) > 2 ? 'var(--hn-err)' : '' }">
          {{ fmtPct(primarySummary.loss_rate) }}
        </div>
        <div class="kpi-sub">收/发包 {{ primarySummary.received_packets }}/{{ primarySummary.total_packets }}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">最小 / 中位 / 平均</div>
        <div class="kpi-value kpi-value-md">
          {{ fmtNum(primarySummary.min_rtt) }} / {{ fmtNum(primarySummary.median_rtt) }} / {{ fmtMs(primarySummary.avg_rtt) }}
        </div>
        <div class="kpi-sub">最大时延 {{ fmtMs(primarySummary.max_rtt) }}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">精确 P95 / P99</div>
        <div class="kpi-value kpi-value-md">
          {{ fmtNum(primarySummary.p95_rtt) }} / {{ fmtMs(primarySummary.p99_rtt) }}
        </div>
        <div class="kpi-sub">基于全部原始成功包样本计算</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">平均抖动 / 标准差</div>
        <div class="kpi-value kpi-value-md">
          {{ fmtNum(primarySummary.avg_jitter, 2) }} / {{ fmtMs(primarySummary.stddev, 2) }}
        </div>
        <div class="kpi-sub">相邻成功包 |RTT差| 均值</div>
      </div>
    </div>

    <!-- SmokePing main chart -->
    <div class="panel">
      <div class="panel-header">
        <div>
          <div class="panel-title">SmokePing 风格延迟分布与丢包图</div>
          <div class="panel-subtitle">支持滚轮缩放与拖动时间轴，点击任意异常时间点可查看原始每包 RTT 与解析 IP</div>
        </div>
      </div>
      <SmokePingChart
        v-if="primaryPoints.length"
        :points="primaryPoints"
        :compare-series="compareSeries"
        height="360px"
        @select-point="selectedPoint = $event"
      />
      <el-empty v-else description="所选时间范围内无 ICMP 探测样本" :image-size="70" />
    </div>

    <!-- Clicked point detail inspector -->
    <div v-if="selectedPoint" class="panel">
      <div class="panel-header">
        <div class="panel-title">单周期原始探测详情（{{ formatTime(selectedPoint.ts) }}）</div>
        <el-button size="small" text @click="selectedPoint = null">关闭</el-button>
      </div>
      <el-descriptions :column="4" border size="small">
        <el-descriptions-item label="实际解析 IP">
          <span class="mono">{{ selectedPoint.resolved_ip || '-' }} ({{ selectedPoint.ip_version }})</span>
        </el-descriptions-item>
        <el-descriptions-item label="发包 / 收包">
          <span class="mono">{{ selectedPoint.sent }} / {{ selectedPoint.received }}</span>
        </el-descriptions-item>
        <el-descriptions-item label="丢包率">
          <span class="mono">{{ selectedPoint.loss_rate.toFixed(1) }}%</span>
        </el-descriptions-item>
        <el-descriptions-item label="抖动">
          <span class="mono">{{ fmtMs(selectedPoint.jitter, 3) }}</span>
        </el-descriptions-item>
        <el-descriptions-item label="原始成功包 RTT 序列 (ms)" :span="4">
          <span class="mono">
            {{ selectedPoint.rtt_samples?.length ? selectedPoint.rtt_samples.map((x) => x.toFixed(2)).join(' , ') : '无有效回包' }}
          </span>
          <span v-if="selectedPoint.error_msg" style="color: var(--hn-err); margin-left: 12px">
            错误：{{ selectedPoint.error_msg }}
          </span>
        </el-descriptions-item>
      </el-descriptions>
    </div>

    <!-- Calendar Network Quality Heatmap (Date x Hour) -->
    <HeatmapCalendar :default-days="30" :targets="icmpTargets" :target-id="primaryId" />

    <!-- TCP Probe Results Section -->
    <div class="panel">
      <div class="panel-header">
        <div>
          <div class="panel-title">TCP 端口建连质量监测</div>
          <div class="panel-subtitle">用于补充禁 Ping 或仅开放应用端口的目标，精确区分超时、Connection Refused 与网络不可达</div>
        </div>
        <el-select v-model="selectedTcpId" clearable placeholder="全部 TCP 目标" size="small" style="width: 220px" @change="loadTCP">
          <el-option v-for="t in tcpTargets" :key="t.id" :label="`${t.name} (:${t.port})`" :value="t.id" />
        </el-select>
      </div>
      <div v-if="tcpSummary" style="display: flex; gap: 16px; margin-bottom: 10px; font-size: 12px; color: var(--hn-text-muted)">
        <span>总探测：<b class="mono">{{ tcpSummary.total }}</b></span>
        <span>建连成功率：<b class="mono">{{ fmtPct(tcpSummary.success_rate) }}</b></span>
        <span>平均建连：<b class="mono">{{ fmtMs(tcpSummary.avg_connect_ms) }}</b></span>
        <span>P95 建连：<b class="mono">{{ fmtMs(tcpSummary.p95_connect_ms) }}</b></span>
      </div>
      <el-table :data="tcpRecords.slice(-50).reverse()" size="small" stripe max-height="280">
        <el-table-column label="时间" width="160">
          <template #default="{ row }"><span class="mono">{{ formatTime(row.ts) }}</span></template>
        </el-table-column>
        <el-table-column label="目标" min-width="150">
          <template #default="{ row }">{{ targetName(row.target_id) }}</template>
        </el-table-column>
        <el-table-column label="解析 IP" width="150">
          <template #default="{ row }"><span class="mono">{{ row.resolved_ip || '-' }}</span></template>
        </el-table-column>
        <el-table-column label="结果" width="90">
          <template #default="{ row }">
            <el-tag :type="row.success ? 'success' : 'danger'" size="small">{{ row.success ? '成功' : '失败' }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="建连耗时" width="100">
          <template #default="{ row }"><span class="mono">{{ fmtMs(row.connect_ms) }}</span></template>
        </el-table-column>
        <el-table-column prop="error_type" label="错误类型" width="150">
          <template #default="{ row }"><span class="mono">{{ row.error_type }}</span></template>
        </el-table-column>
        <el-table-column prop="error_msg" label="详情" min-width="180" show-overflow-tooltip />
      </el-table>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { api, fmtMs, fmtPct, formatTime } from '@/api/client'
import { useAppStore } from '@/stores/app'
import SmokePingChart, { type ICMPPoint } from '@/components/SmokePingChart.vue'
import HeatmapCalendar from '@/components/HeatmapCalendar.vue'

const app = useAppStore()
const allTargets = ref<any[]>([])
const primaryId = ref<number | null>(null)
const compareIds = ref<number[]>([])
const seriesMap = ref<Record<string, ICMPPoint[]>>({})
const summariesMap = ref<Record<string, any>>({})
const selectedPoint = ref<ICMPPoint | null>(null)

const selectedTcpId = ref<number | null>(null)
const tcpRecords = ref<any[]>([])
const tcpSummary = ref<any>(null)

const icmpTargets = computed(() => allTargets.value.filter((t) => t.probe_type === 'icmp'))
const tcpTargets = computed(() => allTargets.value.filter((t) => t.probe_type === 'tcp'))

const primaryPoints = computed(() => (primaryId.value ? seriesMap.value[String(primaryId.value)] || [] : []))
const primarySummary = computed(() => (primaryId.value ? summariesMap.value[String(primaryId.value)] || null : null))

const compareColors = ['#38bdf8', '#f59e0b', '#a855f7', '#ec4899']
const compareSeries = computed(() =>
  compareIds.value.map((id, idx) => {
    const t = allTargets.value.find((x) => x.id === id)
    return {
      name: t ? `${t.name} (中位数)` : `目标#${id}`,
      color: compareColors[idx % compareColors.length],
      points: seriesMap.value[String(id)] || [],
    }
  })
)

function targetName(id: number) {
  return allTargets.value.find((x) => x.id === id)?.name || `#${id}`
}

function fmtNum(val: number | null | undefined, digits = 1): string {
  if (val === null || val === undefined || Number.isNaN(val)) return '-'
  return val.toFixed(digits)
}

async function loadTargets() {
  const res = await api.get<{ targets: any[] }>('/api/v1/targets')
  allTargets.value = res.targets || []
  if (!primaryId.value && icmpTargets.value.length > 0) {
    const enabled = icmpTargets.value.find((t) => t.enabled) || icmpTargets.value[0]
    primaryId.value = enabled.id
  }
}

async function loadICMP() {
  const ids = [primaryId.value, ...compareIds.value].filter(Boolean) as number[]
  if (ids.length === 0) return
  const res = await api.get<{ series: Record<string, ICMPPoint[]>; summaries: Record<string, any> }>(
    `/api/v1/metrics/icmp?target_ids=${ids.join(',')}&${app.rangeQuery}`
  )
  seriesMap.value = res.series || {}
  summariesMap.value = res.summaries || {}
}

async function loadTCP() {
  const q = selectedTcpId.value ? `target_id=${selectedTcpId.value}&${app.rangeQuery}` : app.rangeQuery
  const res = await api.get<any>(`/api/v1/metrics/tcp?${q}`)
  tcpRecords.value = res.records || []
  tcpSummary.value = res.summary || null
}

async function loadAll() {
  await loadTargets()
  await Promise.all([loadICMP(), loadTCP()])
}

let sseDebounce: number | null = null
onMounted(loadAll)
onBeforeUnmount(() => {
  if (sseDebounce) clearTimeout(sseDebounce)
})
watch(() => app.rangeQuery, () => {
  loadICMP()
  loadTCP()
})
watch(() => app.liveTick, () => {
  if (sseDebounce) return
  sseDebounce = window.setTimeout(() => {
    sseDebounce = null
    loadICMP()
  }, 5000)
})
</script>
