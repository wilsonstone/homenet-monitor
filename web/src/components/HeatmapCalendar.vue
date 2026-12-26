<template>
  <div class="panel">
    <div class="panel-header" style="flex-wrap: wrap">
      <div>
        <div class="panel-title">网络质量日历热力图（日期 × 小时）</div>
        <div class="panel-subtitle">
          日间基线 <span class="mono">{{ dayBaseline }} ms</span>
          <template v-if="eveningPeak?.hours_sampled">
            · 晚高峰(19–23时) 均延 <span class="mono">{{ fmtMs(eveningPeak.avg_rtt_ms) }}</span> / 丢包 <span class="mono">{{ fmtPct(eveningPeak.avg_loss_pct) }}</span>
          </template>
          <span v-else> · 点击任意色块查看该小时详细质量数据</span>
        </div>
      </div>
      <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
        <el-select v-if="targets?.length" v-model="selectedTarget" clearable placeholder="全部 ICMP 目标" size="small" style="width: 170px" @change="load">
          <el-option v-for="t in targets" :key="t.id" :label="t.name" :value="t.id" />
        </el-select>
        <el-radio-group v-model="days" size="small" @change="load">
          <el-radio-button :value="14">14天</el-radio-button>
          <el-radio-button :value="30">30天</el-radio-button>
        </el-radio-group>
      </div>
    </div>

    <div class="hm-legend">
      <span><i class="sw" style="background: #22c55e" /> 正常</span>
      <span><i class="sw" style="background: #eab308" /> 轻微下降</span>
      <span><i class="sw" style="background: #f97316" /> 明显下降</span>
      <span><i class="sw" style="background: #ef4444" /> 严重丢包/中断</span>
      <span><i class="sw" style="background: #334155" /> 无数据</span>
      <span class="hm-tip">纵轴 19:00–22:00 便于快速观察晚高峰拥塞规律</span>
    </div>

    <div class="hm-scroll" v-loading="loading">
      <div class="hm-grid" :style="{ gridTemplateColumns: `46px repeat(${dates.length}, minmax(18px, 1fr))` }">
        <!-- Date Header -->
        <div class="hm-corner">时\日</div>
        <div v-for="d in dates" :key="d" class="hm-date-hdr mono" :title="d">{{ d.slice(5) }}</div>

        <!-- 24 Hour Rows -->
        <template v-for="hr in 24" :key="hr">
          <div class="hm-hr-lbl mono" :class="{ peak: hr - 1 >= 19 && hr - 1 <= 22 }">
            {{ String(hr - 1).padStart(2, '0') }}:00
          </div>
          <div
            v-for="d in dates"
            :key="`${d}-${hr - 1}`"
            class="hm-cell"
            :class="[cellClass(cellMap[`${d}-${hr - 1}`]?.level), { selected: activeCell?.date === d && activeCell?.hour === hr - 1 }]"
            :title="cellTooltip(cellMap[`${d}-${hr - 1}`])"
            @click="onSelectCell(cellMap[`${d}-${hr - 1}`])"
          />
        </template>
      </div>
    </div>

    <!-- Clicked Hour Detail Bar -->
    <div v-if="activeCell" class="hm-detail">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px">
        <span class="mono" style="font-weight: 600">
          {{ activeCell.date }} {{ String(activeCell.hour).padStart(2, '0') }}:00 – {{ String(activeCell.hour).padStart(2, '0') }}:59
          <el-tag size="small" :type="levelTagType(activeCell.level)" style="margin-left: 8px">{{ levelLabel(activeCell.level) }}</el-tag>
        </span>
        <el-button size="small" text @click="activeCell = null">关闭</el-button>
      </div>
      <div v-if="activeCell.sample_cycles > 0" class="hm-detail-row mono">
        <span>探测周期：<b>{{ activeCell.sample_cycles }}</b></span>
        <span>可用率：<b>{{ fmtPct(activeCell.availability) }}</b></span>
        <span>丢包率：<b>{{ fmtPct(activeCell.loss_rate) }}</b></span>
        <span>平均时延：<b>{{ fmtMs(activeCell.avg_rtt) }}</b></span>
        <span>P95 时延：<b>{{ fmtMs(activeCell.p95_rtt) }}</b></span>
        <span>平均抖动：<b>{{ fmtMs(activeCell.avg_jitter, 2) }}</b></span>
        <span>关联故障：<b>{{ activeCell.incidents }} 次</b></span>
      </div>
      <div v-else class="panel-subtitle">该小时内无监测样本（探针未运行或无采集数据，绝不按正常计分）。</div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { api, fmtMs, fmtPct } from '@/api/client'

interface HeatmapCell {
  date: string
  hour: number
  bucket_ts: number
  level: string
  sample_cycles: number
  availability: number | null
  loss_rate: number | null
  avg_rtt: number | null
  p95_rtt: number | null
  avg_jitter: number | null
  incidents: number
}

const props = withDefaults(
  defineProps<{
    defaultDays?: number
    targets?: any[]
    targetId?: number | null
  }>(),
  { defaultDays: 14, targets: () => [], targetId: null }
)

const days = ref(props.defaultDays)
const selectedTarget = ref<number | null>(props.targetId ?? null)
const loading = ref(false)
const dates = ref<string[]>([])
const cells = ref<HeatmapCell[]>([])
const dayBaseline = ref(0)
const eveningPeak = ref<any>(null)
const activeCell = ref<HeatmapCell | null>(null)

const cellMap = computed(() => {
  const m: Record<string, HeatmapCell> = {}
  for (const c of cells.value) {
    m[`${c.date}-${c.hour}`] = c
  }
  return m
})

function cellClass(level?: string) {
  return `lv-${level || 'no_data'}`
}

function levelLabel(level: string) {
  switch (level) {
    case 'normal': return '正常'
    case 'minor': return '轻微质量下降'
    case 'degraded': return '明显质量下降'
    case 'severe': return '严重丢包或中断'
    default: return '无数据'
  }
}

function levelTagType(level: string) {
  if (level === 'normal') return 'success'
  if (level === 'minor' || level === 'degraded') return 'warning'
  if (level === 'severe') return 'danger'
  return 'info'
}

function cellTooltip(c?: HeatmapCell) {
  if (!c || c.sample_cycles === 0) return `${c?.date || ''} ${c ? String(c.hour).padStart(2, '0') + ':00' : ''} · 无数据`
  return `${c.date} ${String(c.hour).padStart(2, '0')}:00 | ${levelLabel(c.level)} | 均延 ${fmtMs(c.avg_rtt)} | 丢包 ${fmtPct(c.loss_rate)} | 样本 ${c.sample_cycles}`
}

function onSelectCell(c?: HeatmapCell) {
  if (c) activeCell.value = c
}

async function load() {
  loading.value = true
  try {
    const tid = selectedTarget.value || 0
    const res = await api.get<any>(`/api/v1/metrics/heatmap?days=${days.value}&target_id=${tid}`)
    dates.value = res.dates || []
    cells.value = res.cells || []
    dayBaseline.value = res.day_baseline_ms || 0
    eveningPeak.value = res.evening_peak || null
  } finally {
    loading.value = false
  }
}

watch(() => props.targetId, (v) => {
  if (v !== undefined) {
    selectedTarget.value = v
    load()
  }
})

onMounted(load)
</script>

<style scoped>
.hm-legend {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
  font-size: 11px;
  color: var(--hn-text-muted);
  margin-bottom: 10px;
}
.sw {
  display: inline-block;
  width: 10px;
  height: 10px;
  border-radius: 2px;
  margin-right: 4px;
  vertical-align: middle;
}
.hm-tip {
  margin-left: auto;
  color: var(--hn-text-dim);
}
.hm-scroll {
  overflow-x: auto;
}
.hm-grid {
  display: grid;
  gap: 3px;
  align-items: center;
}
.hm-corner, .hm-date-hdr {
  font-size: 10px;
  color: var(--hn-text-dim);
  text-align: center;
  padding-bottom: 2px;
}
.hm-hr-lbl {
  font-size: 10px;
  color: var(--hn-text-dim);
  text-align: right;
  padding-right: 6px;
}
.hm-hr-lbl.peak {
  color: var(--hn-warn);
  font-weight: 600;
}
.hm-cell {
  height: 14px;
  border-radius: 2px;
  cursor: pointer;
  transition: transform 0.1s ease, outline 0.1s ease;
}
.hm-cell:hover {
  transform: scale(1.15);
  outline: 1px solid var(--hn-text);
  z-index: 2;
}
.hm-cell.selected {
  outline: 2px solid var(--hn-accent);
}
.lv-normal { background: #22c55e; }
.lv-minor { background: #eab308; }
.lv-degraded { background: #f97316; }
.lv-severe { background: #ef4444; }
.lv-no_data { background: var(--hn-surface-alt); border: 1px solid var(--hn-border); }

.hm-detail {
  margin-top: 12px;
  padding: 10px 12px;
  border-radius: 6px;
  background: var(--hn-surface-alt);
  border: 1px solid var(--hn-border);
}
.hm-detail-row {
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  font-size: 12px;
  color: var(--hn-text-muted);
}
</style>
