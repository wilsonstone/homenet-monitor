<template>
  <div class="stack-12">
    <!-- Manual MTR Trigger Bar -->
    <div class="panel">
      <div class="panel-header" style="margin-bottom: 10px">
        <div>
          <div class="panel-title">MTR / Traceroute 路由追踪与路径变化分析</div>
          <div class="panel-subtitle">支持 IPv4/IPv6 与 ICMP/UDP/TCP；内置离线 ASN/运营商识别，严格区分中间节点 ICMP 限速与真实转发丢包</div>
        </div>
      </div>

      <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
        <el-select v-model="traceForm.target_id" clearable placeholder="选择已有目标（或右侧输入）" size="small" style="width: 220px" @change="onPickTarget">
          <el-option v-for="t in targets" :key="t.id" :label="`${t.name} (${t.address})`" :value="t.id" />
        </el-select>
        <el-input v-model="traceForm.address" placeholder="目标 IP 或域名，如 223.5.5.5" size="small" style="width: 210px" />
        <el-select v-model="traceForm.protocol" size="small" style="width: 96px">
          <el-option label="ICMP" value="icmp" />
          <el-option label="UDP" value="udp" />
          <el-option label="TCP" value="tcp" />
        </el-select>
        <el-select v-model="traceForm.ip_version" size="small" style="width: 90px">
          <el-option label="自动" value="auto" />
          <el-option label="IPv4" value="ipv4" />
          <el-option label="IPv6" value="ipv6" />
        </el-select>
        <el-input-number v-model="traceForm.rounds" :min="1" :max="8" size="small" style="width: 95px" />
        <span class="panel-subtitle">轮/跳</span>
        <el-button type="primary" size="small" :loading="running" @click="runTrace">执行 MTR 追踪</el-button>
        <el-button size="small" @click="loadTraces">刷新历史</el-button>
      </div>
    </div>

    <!-- Active Trace Detail + Analysis + Chart -->
    <template v-if="activeTrace">
      <div class="grid-2">
        <div class="panel">
          <div class="panel-header">
            <div>
              <div class="panel-title">
                路径分析与判断依据：{{ activeTrace.target_name || activeTrace.address }}
                <span class="mono" style="font-weight: 400; color: var(--hn-text-muted)">({{ activeTrace.resolved_ip || activeTrace.address }})</span>
              </div>
              <div class="panel-subtitle">
                {{ formatTime(activeTrace.ts) }} · {{ activeTrace.protocol.toUpperCase() }}/{{ activeTrace.ip_version.toUpperCase() }} ·
                触发方式：{{ triggerText(activeTrace.trigger_type) }} · 置信度 <b class="mono">{{ activeTrace.analysis?.confidence ?? 0 }}%</b>
              </div>
            </div>
            <div style="display: flex; gap: 6px; flex-wrap: wrap">
              <el-tag :type="activeTrace.reached ? 'success' : 'warning'" size="small">{{ activeTrace.reached ? '已达终点' : '未达终点' }}</el-tag>
              <el-tag v-if="activeTrace.path_changed" type="danger" size="small">路径变化</el-tag>
              <el-tag v-if="activeTrace.analysis?.cross_isp_suspected" type="warning" size="small">疑似跨网</el-tag>
              <el-tag v-if="activeTrace.analysis?.detour_suspected" type="danger" size="small">疑似绕行</el-tag>
            </div>
          </div>

          <div v-if="activeTrace.error_msg" style="margin-bottom: 10px">
            <el-alert :title="activeTrace.error_msg" type="error" :closable="false" />
          </div>

          <div style="margin-bottom: 8px; font-size: 12px">
            <span style="color: var(--hn-text-dim)">ASN 路径：</span>
            <span class="mono">{{ activeTrace.analysis?.asn_path?.length ? activeTrace.analysis.asn_path.join(' → ') : '未知 / 纯内网' }}</span>
          </div>

          <div style="font-weight: 600; font-size: 12px; margin-bottom: 4px">判断依据</div>
          <ul style="margin: 0 0 8px; padding-left: 18px; color: var(--hn-text-muted); font-size: 12px">
            <li v-for="(r, i) in activeTrace.analysis?.reasons || []" :key="i">{{ r }}</li>
          </ul>

          <div style="font-weight: 600; font-size: 12px; margin-bottom: 4px">防误判与反向证据</div>
          <ul style="margin: 0; padding-left: 18px; color: var(--hn-text-dim); font-size: 12px">
            <li v-for="(c, i) in activeTrace.analysis?.counter_evidence || []" :key="i">{{ c }}</li>
          </ul>
        </div>

        <div class="panel">
          <div class="panel-header">
            <div class="panel-title">逐跳时延阶梯图（最小 / 平均 / 最大）</div>
          </div>
          <EChartBox v-if="activeTrace.hops?.length" :option="hopChartOption" height="230px" />
          <el-empty v-else description="无逐跳数据" :image-size="50" />
        </div>
      </div>

      <!-- Hop-by-Hop Table -->
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">逐跳明细（共 {{ activeTrace.total_hops }} 跳）</div>
        </div>
        <el-table :data="activeTrace.hops || []" size="small" stripe>
          <el-table-column prop="hop" label="跳" width="52">
            <template #default="{ row }"><span class="mono">{{ row.hop }}</span></template>
          </el-table-column>
          <el-table-column label="节点 IP / 主机名" min-width="200" show-overflow-tooltip>
            <template #default="{ row }">
              <div class="mono">{{ row.ip || '* (超时/无响应)' }}</div>
              <div v-if="row.hostname" style="font-size: 11px; color: var(--hn-text-dim)">{{ row.hostname }}</div>
            </template>
          </el-table-column>
          <el-table-column label="ASN / 运营商" min-width="150">
            <template #default="{ row }">
              <span class="mono">{{ row.asn || '未知' }}</span>
              <span style="margin-left: 6px; color: var(--hn-text-muted)">{{ row.isp || '未知' }}</span>
            </template>
          </el-table-column>
          <el-table-column prop="geo" label="地理归属" width="110" />
          <el-table-column label="丢包率" width="105">
            <template #default="{ row }">
              <span class="mono" :style="{ color: row.loss_rate > 0 && !row.rate_limited_suspected ? 'var(--hn-err)' : '' }">
                {{ row.loss_rate.toFixed(1) }}% ({{ row.received }}/{{ row.sent }})
              </span>
            </template>
          </el-table-column>
          <el-table-column label="最小 / 平均 / 最大" width="170">
            <template #default="{ row }">
              <span class="mono">{{ fmtMs(row.min_ms) }} / {{ fmtMs(row.avg_ms) }} / {{ fmtMs(row.max_ms) }}</span>
            </template>
          </el-table-column>
          <el-table-column label="抖动" width="84">
            <template #default="{ row }"><span class="mono">{{ fmtMs(row.jitter_ms, 2) }}</span></template>
          </el-table-column>
          <el-table-column label="诊断标注" min-width="190">
            <template #default="{ row }">
              <el-tooltip v-if="row.rate_limited_suspected" :content="row.rate_limit_reason" placement="top">
                <el-tag type="info" size="small">疑似中间节点 ICMP 限速（非转发丢包）</el-tag>
              </el-tooltip>
              <el-tag v-else-if="activeTrace.analysis?.latency_jump_hop === row.hop" type="warning" size="small">
                时延跃升 +{{ activeTrace.analysis.latency_jump_ms }} ms
              </el-tag>
              <span v-else class="panel-subtitle">-</span>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </template>

    <!-- Historical Traces + Path Diff -->
    <div class="panel">
      <div class="panel-header" style="flex-wrap: wrap">
        <div class="panel-title">历史路由记录与路径对比</div>
        <div style="display: flex; gap: 8px; align-items: center">
          <el-select v-model="diffFromId" clearable placeholder="基线记录" size="small" style="width: 190px">
            <el-option v-for="tr in traces" :key="tr.id" :label="`#${tr.id} ${tr.address} (${formatShortTime(tr.ts)})`" :value="tr.id" />
          </el-select>
          <span>vs</span>
          <el-select v-model="diffToId" clearable placeholder="对比记录" size="small" style="width: 190px">
            <el-option v-for="tr in traces" :key="tr.id" :label="`#${tr.id} ${tr.address} (${formatShortTime(tr.ts)})`" :value="tr.id" />
          </el-select>
          <el-button size="small" :disabled="!diffFromId || !diffToId" @click="runDiff">对比路径</el-button>
        </div>
      </div>

      <el-table :data="traces" size="small" stripe max-height="260" @row-click="onSelectTrace">
        <el-table-column prop="id" label="ID" width="60" />
        <el-table-column label="时间" width="155">
          <template #default="{ row }"><span class="mono">{{ formatTime(row.ts) }}</span></template>
        </el-table-column>
        <el-table-column label="目标" min-width="170">
          <template #default="{ row }">{{ row.target_name || row.address }} <span class="mono" style="color: var(--hn-text-dim)">({{ row.resolved_ip || '-' }})</span></template>
        </el-table-column>
        <el-table-column label="协议" width="90">
          <template #default="{ row }"><span class="mono">{{ row.protocol.toUpperCase() }}/{{ row.ip_version.toUpperCase() }}</span></template>
        </el-table-column>
        <el-table-column prop="total_hops" label="跳数" width="64" />
        <el-table-column label="终点均延" width="95">
          <template #default="{ row }"><span class="mono">{{ fmtMs(row.dest_avg_ms) }}</span></template>
        </el-table-column>
        <el-table-column label="状态" width="130">
          <template #default="{ row }">
            <el-tag v-if="row.path_changed" type="danger" size="small">路径已变更</el-tag>
            <el-tag v-else :type="row.reached ? 'success' : 'warning'" size="small">{{ row.reached ? '稳定可达' : '未达终点' }}</el-tag>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <!-- Diff Drawer -->
    <el-dialog v-model="diffVisible" title="历史路由路径逐跳对比 (Diff)" width="820px">
      <template v-if="diffResult">
        <el-alert
          :type="diffResult.analysis?.path_changed ? 'warning' : 'success'"
          :closable="false"
          style="margin-bottom: 12px"
          :title="(diffResult.analysis?.reasons || []).join('；')"
        />
        <el-table :data="diffResult.diffs || []" size="small" stripe>
          <el-table-column prop="hop" label="跳" width="52" />
          <el-table-column label="基线 IP / ASN" min-width="200">
            <template #default="{ row }"><span class="mono">{{ row.from_ip || '*' }} ({{ row.from_asn || '-' }})</span></template>
          </el-table-column>
          <el-table-column label="基线均延" width="90">
            <template #default="{ row }"><span class="mono">{{ fmtMs(row.from_avg_ms) }}</span></template>
          </el-table-column>
          <el-table-column label="对比 IP / ASN" min-width="200">
            <template #default="{ row }">
              <span class="mono" :style="{ color: row.changed ? 'var(--hn-warn)' : '' }">{{ row.to_ip || '*' }} ({{ row.to_asn || '-' }})</span>
            </template>
          </el-table-column>
          <el-table-column label="对比均延" width="90">
            <template #default="{ row }"><span class="mono">{{ fmtMs(row.to_avg_ms) }}</span></template>
          </el-table-column>
          <el-table-column label="变化" width="76">
            <template #default="{ row }">
              <el-tag v-if="row.changed" type="warning" size="small">变更</el-tag>
              <span v-else class="panel-subtitle">一致</span>
            </template>
          </el-table-column>
        </el-table>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage } from 'element-plus'
import type { EChartsOption } from 'echarts'
import { api, ApiError, fmtMs, formatShortTime, formatTime } from '@/api/client'
import { useAppStore } from '@/stores/app'
import EChartBox from '@/components/EChartBox.vue'

const app = useAppStore()
const targets = ref<any[]>([])
const traces = ref<any[]>([])
const activeTrace = ref<any>(null)
const running = ref(false)
const diffFromId = ref<number | null>(null)
const diffToId = ref<number | null>(null)
const diffVisible = ref(false)
const diffResult = ref<any>(null)

const traceForm = reactive({
  target_id: null as number | null,
  address: '223.5.5.5',
  protocol: 'icmp',
  ip_version: 'auto',
  rounds: 4,
})

function triggerText(t: string) {
  if (t === 'scheduled') return '定时巡检'
  if (t === 'incident') return '故障自动取证'
  return '手动执行'
}

function onPickTarget(id: number | null) {
  if (!id) return
  const t = targets.value.find((x) => x.id === id)
  if (t) {
    traceForm.address = t.address
    traceForm.ip_version = t.ip_version || 'auto'
  }
}

const hopChartOption = computed<EChartsOption>(() => {
  const isDark = app.dark
  const textColor = isDark ? '#95a7be' : '#475569'
  const gridColor = isDark ? 'rgba(148,168,198,0.13)' : 'rgba(100,116,139,0.2)'
  const primaryLine = isDark ? '#22d3ee' : '#0891b2'
  const hops = activeTrace.value?.hops || []
  return {
    animation: false,
    grid: { top: 44, left: 48, right: 20, bottom: 26 },
    legend: { top: 0, left: 'center', textStyle: { color: textColor, fontSize: 12 } },
    tooltip: {
      trigger: 'axis',
      backgroundColor: isDark ? '#141c2a' : '#ffffff',
      borderColor: isDark ? '#2c3c54' : '#cbd5e1',
      textStyle: { color: isDark ? '#eef3f9' : '#0c1421', fontSize: 12.5 },
    },
    xAxis: {
      type: 'category',
      data: hops.map((h: any) => `#${h.hop}`),
      axisLabel: { color: textColor, fontSize: 11.5 },
      axisLine: { lineStyle: { color: gridColor } },
    },
    yAxis: {
      type: 'value',
      name: 'ms',
      nameTextStyle: { color: textColor, fontSize: 11.5 },
      axisLabel: { color: textColor, fontSize: 11.5 },
      splitLine: { lineStyle: { color: gridColor } },
    },
    series: [
      { name: '平均时延', type: 'line', smooth: false, itemStyle: { color: primaryLine }, lineStyle: { width: 2, color: primaryLine }, data: hops.map((h: any) => h.avg_ms) },
      { name: '最大时延', type: 'line', lineStyle: { type: 'dashed', width: 1.4, color: '#f59e0b' }, itemStyle: { color: '#f59e0b' }, data: hops.map((h: any) => h.max_ms) },
      { name: '最小时延', type: 'line', lineStyle: { width: 1.4, color: '#10b981' }, itemStyle: { color: '#10b981' }, data: hops.map((h: any) => h.min_ms) },
    ],
  }
})

async function runTrace() {
  if (!traceForm.address.trim()) {
    ElMessage.warning('请输入目标 IP 或域名')
    return
  }
  running.value = true
  try {
    const tr = await api.post<any>('/api/v1/routing/trace', {
      target_id: traceForm.target_id || 0,
      address: traceForm.address.trim(),
      protocol: traceForm.protocol,
      ip_version: traceForm.ip_version,
      rounds: traceForm.rounds,
    })
    activeTrace.value = tr
    ElMessage.success(`MTR 追踪完成：共 ${tr.total_hops} 跳`)
    await loadTraces()
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '执行 MTR 失败')
  } finally {
    running.value = false
  }
}

async function loadTraces() {
  const [tgRes, trRes] = await Promise.all([
    api.get<{ targets: any[] }>('/api/v1/targets'),
    api.get<{ traces: any[] }>('/api/v1/routing/traces?limit=50'),
  ])
  targets.value = (tgRes.targets || []).filter((t) => t.probe_type === 'icmp' || t.probe_type === 'tcp')
  traces.value = trRes.traces || []
  if (!activeTrace.value && traces.value.length > 0) {
    activeTrace.value = traces.value[0]
  }
}

function onSelectTrace(row: any) {
  activeTrace.value = row
}

async function runDiff() {
  if (!diffFromId.value || !diffToId.value) return
  try {
    diffResult.value = await api.get<any>(`/api/v1/routing/diff?from_id=${diffFromId.value}&to_id=${diffToId.value}`)
    diffVisible.value = true
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '路径对比失败')
  }
}

onMounted(loadTraces)
</script>
