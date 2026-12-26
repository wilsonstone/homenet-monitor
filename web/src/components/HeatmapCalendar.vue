<template>
  <section class="panel" aria-label="网络质量日历热力图">
    <div class="panel-header">
      <div>
        <div class="panel-title">网络质量日历热力图（日期 × 小时）</div>
        <div class="panel-subtitle">
          日间基线 <span class="mono">{{ dayBaseline }} ms</span>
          <template v-if="eveningPeak?.hours_sampled">
            · 晚高峰 (19:00~23:00) 均延 <span class="mono">{{ fmtMs(eveningPeak.avg_rtt_ms) }}</span> · 丢包 <span class="mono">{{ fmtPct(eveningPeak.avg_loss_pct) }}</span>
          </template>
          <span v-else> · 点击任意色块查看该小时详细质量数据</span>
        </div>
      </div>
      <div class="toolbar-group">
        <el-select
          v-if="targets?.length"
          v-model="selectedTarget"
          clearable
          placeholder="全部 ICMP 目标"
          size="small"
          style="width: 175px"
          @change="load"
        >
          <el-option v-for="t in targets" :key="t.id" :label="t.name" :value="t.id" />
        </el-select>
        <el-radio-group v-model="days" size="small" @change="load">
          <el-radio-button :value="14">14天</el-radio-button>
          <el-radio-button :value="30">30天</el-radio-button>
        </el-radio-group>
      </div>
    </div>

    <div class="hm-legend">
      <span class="hm-leg-item"><i class="sw lv-normal" /> 正常</span>
      <span class="hm-leg-item"><i class="sw lv-minor" /> 轻微下降</span>
      <span class="hm-leg-item"><i class="sw lv-degraded" /> 明显下降</span>
      <span class="hm-leg-item"><i class="sw lv-severe" /> 严重丢包/中断</span>
      <span class="hm-leg-item"><i class="sw lv-no_data" /> 无数据</span>
      <span class="hm-tip">琥珀色标记行 (19:00~22:00) 便于快速观察晚高峰拥塞规律</span>
    </div>

    <div class="hm-scroll" v-loading="loading">
      <div
        class="hm-grid"
        :style="{ gridTemplateColumns: `50px repeat(${dates.length}, minmax(33px, 1fr))` }"
      >
        <div class="hm-corner">时/日</div>
        <div v-for="d in dates" :key="d" class="hm-date-hdr mono" :title="d">{{ d.slice(5) }}</div>

        <template v-for="hr in 24" :key="hr">
          <div class="hm-hr-lbl mono" :class="{ peak: hr - 1 >= 19 && hr - 1 <= 22 }">
            {{ String(hr - 1).padStart(2, '0') }}:00
          </div>
          <button
            v-for="d in dates"
            :key="`${d}-${hr - 1}`"
            type="button"
            class="hm-cell"
            :class="[
              cellClass(cellMap[`${d}-${hr - 1}`]?.level),
              {
                peak: hr - 1 >= 19 && hr - 1 <= 22,
                selected: activeCell?.date === d && activeCell?.hour === hr - 1,
              },
            ]"
            :title="cellTooltip(cellMap[`${d}-${hr - 1}`])"
            :aria-label="cellTooltip(cellMap[`${d}-${hr - 1}`])"
            @click="onSelectCell(cellMap[`${d}-${hr - 1}`])"
          />
        </template>
      </div>
    </div>

    <!-- Clicked Hour Detail Strip -->
    <div v-if="activeCell" class="hm-detail">
      <div class="hm-detail-head">
        <div class="hm-detail-title mono">
          <span>{{ activeCell.date }} {{ String(activeCell.hour).padStart(2, '0') }}:00 ~ {{ String(activeCell.hour).padStart(2, '0') }}:59</span>
          <el-tag size="small" :type="levelTagType(activeCell.level)">{{ levelLabel(activeCell.level) }}</el-tag>
        </div>
        <el-button size="small" text @click="activeCell = null">关闭</el-button>
      </div>

      <div v-if="activeCell.sample_cycles > 0" class="hm-detail-metrics">
        <div class="hm-metric"><span class="hm-m-k">探测周期</span><b class="mono">{{ activeCell.sample_cycles }}</b></div>
        <div class="hm-metric"><span class="hm-m-k">可用率</span><b class="mono">{{ fmtPct(activeCell.availability) }}</b></div>
        <div class="hm-metric"><span class="hm-m-k">丢包率</span><b class="mono">{{ fmtPct(activeCell.loss_rate) }}</b></div>
        <div class="hm-metric"><span class="hm-m-k">平均时延</span><b class="mono">{{ fmtMs(activeCell.avg_rtt) }}</b></div>
        <div class="hm-metric"><span class="hm-m-k">P95 时延</span><b class="mono">{{ fmtMs(activeCell.p95_rtt) }}</b></div>
        <div class="hm-metric"><span class="hm-m-k">平均抖动</span><b class="mono">{{ fmtMs(activeCell.avg_jitter, 2) }}</b></div>
        <div class="hm-metric"><span class="hm-m-k">关联故障</span><b class="mono">{{ activeCell.incidents }} 次</b></div>
      </div>
      <div v-else class="panel-subtitle">
        该小时内无监测样本（探针未运行或无采集数据，不按正常计分）。
      </div>
    </div>
  </section>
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
  if (!c || c.sample_cycles === 0) {
    return `${c?.date || ''} ${c ? String(c.hour).padStart(2, '0') + ':00' : ''} · 无数据`
  }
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

watch(
  () => props.targetId,
  (v) => {
    if (v !== undefined) {
      selectedTarget.value = v
      load()
    }
  }
)

onMounted(load)
</script>

<style scoped>
.hm-legend {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 14px;
  font-size: 12.5px;
  color: var(--hn-text-muted);
  margin-bottom: 12px;
}

.hm-leg-item {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.sw {
  display: inline-block;
  width: 11px;
  height: 11px;
  border-radius: 3px;
}

.hm-tip {
  margin-left: auto;
  color: var(--hn-text-dim);
}

.hm-scroll {
  overflow-x: auto;
  padding-bottom: 2px;
}

.hm-grid {
  display: grid;
  gap: 3px;
  align-items: center;
  min-width: 340px;
}

.hm-corner,
.hm-date-hdr {
  font-size: 11px;
  color: var(--hn-text-dim);
  text-align: center;
  padding-bottom: 4px;
  white-space: nowrap;
}

.hm-hr-lbl {
  font-size: 11px;
  color: var(--hn-text-dim);
  text-align: right;
  padding-right: 8px;
  line-height: 15px;
}

.hm-hr-lbl.peak {
  color: var(--hn-warn);
  font-weight: 700;
}

.hm-cell {
  appearance: none;
  padding: 0;
  margin: 0;
  width: 100%;
  height: 15px;
  border-radius: 3px;
  border: 1px solid transparent;
  cursor: pointer;
  transition: transform 120ms var(--hn-ease), border-color 120ms var(--hn-ease);
}

.hm-cell:hover {
  transform: scale(1.12);
  border-color: var(--hn-text);
  z-index: 2;
}

.hm-cell.selected {
  border-color: var(--hn-accent);
  box-shadow: 0 0 0 1px var(--hn-accent);
  z-index: 3;
}

.lv-normal { background: #10b981; }
.lv-minor { background: #eab308; }
.lv-degraded { background: #f97316; }
.lv-severe { background: #f43f5e; }
.lv-no_data {
  background: var(--hn-hm-empty);
  border-color: var(--hn-hm-empty-border);
}

.hm-detail {
  margin-top: 14px;
  padding-top: 12px;
  border-top: 1px solid var(--hn-divider);
}

.hm-detail-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  margin-bottom: 8px;
}

.hm-detail-title {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13.5px;
  font-weight: 600;
  color: var(--hn-text);
  flex-wrap: wrap;
}

.hm-detail-metrics {
  display: flex;
  flex-wrap: wrap;
  gap: 16px 24px;
  font-size: 13px;
  color: var(--hn-text);
}

.hm-metric {
  display: inline-flex;
  align-items: baseline;
  gap: 6px;
}

.hm-m-k {
  color: var(--hn-text-dim);
}
</style>
