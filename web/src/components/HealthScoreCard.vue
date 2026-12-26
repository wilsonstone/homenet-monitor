<template>
  <div class="panel">
    <div class="panel-header">
      <div>
        <div class="panel-title">网络健康评分（可解释模型）</div>
        <div class="panel-subtitle">{{ report?.summary || '正在采集指标...' }}</div>
      </div>
      <div class="score-badge" :class="gradeClass">
        <span class="score-num mono">{{ report?.data_sufficient && report.score !== null ? report.score.toFixed(1) : '—' }}</span>
        <span class="score-grade">{{ report?.grade || '数据不足' }}</span>
      </div>
    </div>

    <div class="dim-grid">
      <div v-for="d in report?.dimensions || []" :key="d.key" class="dim-item">
        <div class="dim-top">
          <span class="dim-name">{{ d.name }} <small class="mono">({{ d.weight }}%)</small></span>
          <span class="dim-val mono" :class="dimColor(d.score, d.data_sufficient)">
            {{ d.data_sufficient && d.score !== null ? `${d.score.toFixed(1)} 分` : '数据不足' }}
          </span>
        </div>
        <div class="dim-detail">{{ d.detail }}</div>
        <div class="dim-note">{{ d.deduction_note }}</div>
        <div class="dim-formula">公式：{{ d.formula }}</div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue'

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

const gradeClass = computed(() => {
  if (!props.report?.data_sufficient || props.report.score === null) return 'grade-pending'
  const s = props.report.score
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
</script>

<style scoped>
.score-badge {
  display: flex;
  align-items: baseline;
  gap: 8px;
  padding: 6px 14px;
  border-radius: 6px;
  border: 1px solid var(--hn-border);
}
.score-num { font-size: 26px; font-weight: 800; }
.score-grade { font-size: 13px; font-weight: 600; }
.grade-ok { color: var(--hn-ok); border-color: rgba(34, 197, 94, 0.35); background: rgba(34, 197, 94, 0.08); }
.grade-good { color: var(--hn-info); border-color: rgba(56, 189, 248, 0.35); background: rgba(56, 189, 248, 0.08); }
.grade-warn { color: var(--hn-warn); border-color: rgba(245, 158, 11, 0.35); background: rgba(245, 158, 11, 0.08); }
.grade-err { color: var(--hn-err); border-color: rgba(239, 68, 68, 0.35); background: rgba(239, 68, 68, 0.08); }
.grade-pending { color: var(--hn-text-dim); background: var(--hn-surface-alt); }

.dim-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
  gap: 10px;
}

.dim-item {
  background: var(--hn-surface-alt);
  border: 1px solid var(--hn-border);
  border-radius: 5px;
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.dim-top {
  display: flex;
  justify-content: space-between;
  align-items: center;
}
.dim-name { font-weight: 600; color: var(--hn-text); }
.dim-val { font-weight: 700; font-size: 14px; }
.dim-detail { font-size: 12px; color: var(--hn-text-muted); }
.dim-note { font-size: 11px; color: var(--hn-text-dim); }
.dim-formula { font-size: 11px; color: var(--hn-text-dim); opacity: 0.85; margin-top: 2px; }

.c-ok { color: var(--hn-ok); }
.c-warn { color: var(--hn-warn); }
.c-err { color: var(--hn-err); }
.c-dim { color: var(--hn-text-dim); }
</style>
