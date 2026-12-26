<template>
  <section class="panel hs-panel" aria-label="网络健康评分">
    <div class="panel-header hs-header">
      <div>
        <div class="panel-title">网络健康评分与可解释维度拆解</div>
        <div class="panel-subtitle">{{ report?.summary || '正在采集多维探测指标...' }}</div>
      </div>
      <button type="button" class="hs-formula-toggle" @click="showFormulas = !showFormulas">
        {{ showFormulas ? '隐藏计算公式' : '查看计算公式' }}
      </button>
    </div>

    <div class="hs-layout">
      <!-- Left: Geometric SVG Score Ring -->
      <div class="hs-score-col">
        <div class="hs-gauge" :class="gradeClass">
          <svg viewBox="0 0 120 120" class="hs-svg" aria-hidden="true">
            <circle cx="60" cy="60" r="50" class="hs-track" />
            <circle
              cx="60"
              cy="60"
              r="50"
              class="hs-arc"
              :stroke-dasharray="circumference"
              :stroke-dashoffset="dashOffset"
            />
          </svg>
          <div class="hs-gauge-center">
            <div class="hs-score-num mono">{{ scoreText }}</div>
            <div class="hs-score-grade">{{ report?.grade || '数据不足' }}</div>
          </div>
        </div>
        <div class="hs-scale-note">
          满分 100 · 缺失维度不按满分补齐
        </div>
      </div>

      <!-- Right: Hairline-divided 6-dimension matrix (Zero nested card cages) -->
      <div class="hs-dims">
        <div v-for="d in report?.dimensions || []" :key="d.key" class="hs-dim-cell">
          <div class="hs-dim-top">
            <div class="hs-dim-name">
              <span>{{ d.name }}</span>
              <span class="hs-weight mono">{{ d.weight }}%</span>
            </div>
            <div class="hs-dim-val mono" :class="dimColor(d.score, d.data_sufficient)">
              {{ d.data_sufficient && d.score !== null ? `${d.score.toFixed(1)}` : '数据不足' }}
            </div>
          </div>

          <div class="hs-bar-track" aria-hidden="true">
            <div
              class="hs-bar-fill"
              :class="dimBarClass(d.score, d.data_sufficient)"
              :style="{ width: d.data_sufficient && d.score !== null ? `${Math.max(2, Math.min(100, d.score))}%` : '0%' }"
            />
          </div>

          <div class="hs-dim-detail">{{ d.detail }}</div>
          <div class="hs-dim-note">{{ d.deduction_note }}</div>
          <div v-if="showFormulas" class="hs-dim-formula mono">{{ d.formula }}</div>
        </div>
      </div>
    </div>
  </section>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'

export interface HealthDimension {
  key: string
  name: string
  weight: number
  score: number | null
  weighted_impact: number
  data_sufficient: boolean
  formula: string
  detail: string
  deduction_note: string
}

export interface HealthReport {
  score: number | null
  grade: string
  data_sufficient: boolean
  summary: string
  dimensions: HealthDimension[]
}

const props = defineProps<{ report: HealthReport | null }>()
const showFormulas = ref(false)

const radius = 50
const circumference = 2 * Math.PI * radius

const scoreVal = computed<number | null>(() =>
  props.report?.data_sufficient && props.report.score !== null ? props.report.score : null
)

const scoreText = computed(() => (scoreVal.value !== null ? scoreVal.value.toFixed(1) : '-'))

const dashOffset = computed(() => {
  if (scoreVal.value === null) return circumference
  const pct = Math.max(0, Math.min(100, scoreVal.value)) / 100
  return circumference * (1 - pct)
})

const gradeClass = computed(() => {
  if (scoreVal.value === null) return 'grade-pending'
  const s = scoreVal.value
  if (s >= 90) return 'grade-ok'
  if (s >= 80) return 'grade-good'
  if (s >= 70) return 'grade-warn'
  return 'grade-err'
})

function dimColor(score: number | null, ok: boolean): string {
  if (!ok || score === null) return 'c-dim'
  if (score >= 90) return 'c-ok'
  if (score >= 70) return 'c-warn'
  return 'c-err'
}

function dimBarClass(score: number | null, ok: boolean): string {
  if (!ok || score === null) return 'b-dim'
  if (score >= 90) return 'b-ok'
  if (score >= 70) return 'b-warn'
  return 'b-err'
}
</script>

<style scoped>
.hs-header {
  margin-bottom: 12px;
}

.hs-formula-toggle {
  border: 1px solid var(--hn-border);
  background: var(--hn-surface-alt);
  color: var(--hn-text-muted);
  border-radius: 6px;
  padding: 5px 11px;
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  transition: background-color 150ms var(--hn-ease), color 150ms var(--hn-ease), border-color 150ms var(--hn-ease);
}

.hs-formula-toggle:hover {
  background: var(--hn-surface-hover);
  border-color: var(--hn-border-strong);
  color: var(--hn-text);
}

.hs-layout {
  display: grid;
  grid-template-columns: 184px minmax(0, 1fr);
  gap: 0;
  border-top: 1px solid var(--hn-divider);
  padding-top: 14px;
}

.hs-score-col {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding-right: 18px;
  border-right: 1px solid var(--hn-divider);
  gap: 8px;
}

.hs-gauge {
  position: relative;
  width: 124px;
  height: 124px;
}

.hs-svg {
  width: 100%;
  height: 100%;
  transform: rotate(-90deg);
}

.hs-track {
  fill: none;
  stroke: var(--hn-surface-alt);
  stroke-width: 7;
}

.hs-arc {
  fill: none;
  stroke: currentColor;
  stroke-width: 7;
  stroke-linecap: round;
  transition: stroke-dashoffset 320ms var(--hn-ease);
}

.hs-gauge-center {
  position: absolute;
  inset: 0;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 2px;
}

.hs-score-num {
  font-size: 28px;
  font-weight: 800;
  letter-spacing: -0.03em;
  line-height: 1.1;
  color: var(--hn-text);
}

.hs-score-grade {
  font-size: 13px;
  font-weight: 600;
  color: currentColor;
}

.hs-scale-note {
  font-size: 12.5px;
  color: var(--hn-text-dim);
  text-align: center;
  line-height: 1.35;
}

.grade-ok { color: var(--hn-ok); }
.grade-good { color: var(--hn-info); }
.grade-warn { color: var(--hn-warn); }
.grade-err { color: var(--hn-err); }
.grade-pending { color: var(--hn-text-dim); }

.hs-dims {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  padding-left: 6px;
}

.hs-dim-cell {
  padding: 10px 14px;
  display: flex;
  flex-direction: column;
  gap: 5px;
  border-bottom: 1px solid var(--hn-divider);
  border-right: 1px solid var(--hn-divider);
  min-width: 0;
}

.hs-dim-cell:nth-child(3n) {
  border-right: none;
}

.hs-dim-cell:nth-last-child(-n + 3) {
  border-bottom: none;
}

.hs-dim-top {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  gap: 8px;
}

.hs-dim-name {
  font-size: 13.5px;
  font-weight: 600;
  color: var(--hn-text);
  display: flex;
  align-items: baseline;
  gap: 6px;
}

.hs-weight {
  font-size: 12px;
  font-weight: 500;
  color: var(--hn-text-dim);
}

.hs-dim-val {
  font-size: 15px;
  font-weight: 700;
  white-space: nowrap;
}

.hs-bar-track {
  height: 4px;
  border-radius: 2px;
  background: var(--hn-surface-alt);
  overflow: hidden;
}

.hs-bar-fill {
  height: 100%;
  border-radius: 2px;
  transition: width 260ms var(--hn-ease);
}

.b-ok { background: var(--hn-ok); }
.b-warn { background: var(--hn-warn); }
.b-err { background: var(--hn-err); }
.b-dim { background: var(--hn-text-dim); }

.hs-dim-detail {
  font-size: 13px;
  color: var(--hn-text-muted);
  line-height: 1.4;
}

.hs-dim-note {
  font-size: 12.5px;
  color: var(--hn-text-dim);
  line-height: 1.4;
}

.hs-dim-formula {
  font-size: 12px;
  color: var(--hn-text-dim);
  padding-top: 4px;
  margin-top: 2px;
  border-top: 1px dashed var(--hn-divider);
  word-break: break-word;
}

.c-ok { color: var(--hn-ok); }
.c-warn { color: var(--hn-warn); }
.c-err { color: var(--hn-err); }
.c-dim { color: var(--hn-text-dim); }

@media (max-width: 1180px) {
  .hs-dims {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .hs-dim-cell:nth-child(3n) {
    border-right: 1px solid var(--hn-divider);
  }
  .hs-dim-cell:nth-child(2n) {
    border-right: none;
  }
  .hs-dim-cell:nth-last-child(-n + 3) {
    border-bottom: 1px solid var(--hn-divider);
  }
  .hs-dim-cell:nth-last-child(-n + 2) {
    border-bottom: none;
  }
}

@media (max-width: 780px) {
  .hs-layout {
    grid-template-columns: 1fr;
    gap: 14px;
  }
  .hs-score-col {
    border-right: none;
    border-bottom: 1px solid var(--hn-divider);
    padding-right: 0;
    padding-bottom: 14px;
  }
  .hs-dims {
    grid-template-columns: 1fr;
    padding-left: 0;
  }
  .hs-dim-cell,
  .hs-dim-cell:nth-child(3n),
  .hs-dim-cell:nth-child(2n) {
    border-right: none;
    padding: 10px 0;
  }
  .hs-dim-cell:nth-last-child(-n + 3),
  .hs-dim-cell:nth-last-child(-n + 2) {
    border-bottom: 1px solid var(--hn-divider);
  }
  .hs-dim-cell:last-child {
    border-bottom: none;
  }
}
</style>
