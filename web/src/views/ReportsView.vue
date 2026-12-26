<template>
  <div class="stack-12">
    <!-- Report Generator Bar -->
    <section class="panel panel-tight">
      <div class="toolbar-row">
        <div>
          <div class="panel-title">网络质量周期报告与运营商报障专用报告</div>
          <div class="panel-subtitle">基于真实历史监测数据生成日报 / 周报 / 月报与运营商报障证据包，明确区分探针离线与宽带实际中断</div>
        </div>
        <div class="toolbar-group">
          <el-button size="small" :loading="generating === 'daily'" @click="generate('daily')">生成日报</el-button>
          <el-button size="small" :loading="generating === 'weekly'" @click="generate('weekly')">生成周报</el-button>
          <el-button size="small" :loading="generating === 'monthly'" @click="generate('monthly')">生成月报</el-button>
          <el-button size="small" type="primary" :loading="generating === 'isp_ticket'" @click="generate('isp_ticket')">
            生成运营商报障报告
          </el-button>
        </div>
      </div>
    </section>

    <!-- Active Report Rich Preview -->
    <section v-if="activeReport" class="panel">
      <div class="panel-header">
        <div>
          <div class="panel-title">
            {{ activeReport.title }}
            <el-tag size="small" :type="activeReport.report_type === 'isp_ticket' ? 'danger' : 'info'">
              {{ reportTypeLabel(activeReport.report_type) }}
            </el-tag>
          </div>
          <div class="panel-subtitle mono">
            编号 {{ activeReport.report_code }} · 统计区间 {{ formatTime(activeReport.from_ms) }} ~ {{ formatTime(activeReport.to_ms) }}
          </div>
        </div>
        <div class="toolbar-group">
          <el-checkbox v-model="exportMask" size="small">默认脱敏导出</el-checkbox>
          <el-button size="small" type="primary" @click="exportReport('html')">导出 HTML</el-button>
          <el-button size="small" @click="exportReport('pdf')">导出 PDF</el-button>
          <el-button size="small" @click="exportReport('csv')">导出 CSV</el-button>
        </div>
      </div>

      <el-alert
        type="info"
        :closable="false"
        show-icon
        style="margin-bottom: 14px"
        :title="repSum.probe_gap_note || '监测覆盖说明'"
      />

      <div class="telemetry-strip" style="margin-bottom: 14px">
        <div class="telemetry-cell accent-cyan">
          <div class="kpi-label">网络可用率</div>
          <div class="kpi-value">{{ fmtPct(repSum.availability_pct) }}</div>
          <div class="kpi-sub mono">
            <template v-if="repDelta.has_prev_data">环比 {{ fmtSigned(repDelta.availability_diff_pct, '%') }}</template>
            <template v-else>无上周期环比样本</template>
          </div>
        </div>
        <div class="telemetry-cell">
          <div class="kpi-label">有效监测覆盖率</div>
          <div class="kpi-value">{{ fmtPct(repSum.monitoring_coverage_pct, 1) }}</div>
          <div class="kpi-sub">样本周期 {{ repSum.sample_cycles ?? 0 }} 次</div>
        </div>
        <div class="telemetry-cell">
          <div class="kpi-label">平均 / P95 / P99 时延</div>
          <div class="kpi-value kpi-value-md">{{ fmtMs(repSum.avg_rtt_ms) }}</div>
          <div class="kpi-sub mono">P95 {{ fmtMs(repSum.p95_rtt_ms) }} · P99 {{ fmtMs(repSum.p99_rtt_ms) }}</div>
        </div>
        <div class="telemetry-cell">
          <div class="kpi-label">平均丢包 / 抖动</div>
          <div class="kpi-value kpi-value-md">{{ fmtPct(repSum.avg_loss_pct) }}</div>
          <div class="kpi-sub mono">抖动 {{ fmtMs(repSum.avg_jitter_ms, 2) }}</div>
        </div>
        <div class="telemetry-cell" :class="(repSum.total_outage_sec || 0) > 0 ? 'accent-err' : 'accent-ok'">
          <div class="kpi-label">累计中断 / 最长中断</div>
          <div class="kpi-value kpi-value-md">{{ formatDuration(repSum.total_outage_sec || 0) }}</div>
          <div class="kpi-sub">最长 {{ formatDuration(repSum.max_outage_sec || 0) }} · {{ repSum.incident_count ?? 0 }} 次事件</div>
        </div>
        <div class="telemetry-cell">
          <div class="kpi-label">宽带测速 / 达标率</div>
          <div class="kpi-value kpi-value-md">
            {{ repSpeed.has_data ? `${repSpeed.avg_down_mbps} Mbps` : '暂无样本' }}
          </div>
          <div class="kpi-sub">
            {{ repSpeed.has_data ? `达标 ${repSpeed.down_compliance_pct ?? '-'}% · 评级 ${repSpeed.bufferbloat_grade || '-'}` : '未产生周期测速' }}
          </div>
        </div>
      </div>

      <!-- Gateway Control + Evening Peak + Recommendations -->
      <div class="grid-2" style="margin-bottom: 14px">
        <div class="panel panel-tight" style="background: var(--hn-surface-alt)">
          <div class="panel-title" style="margin-bottom: 8px">本地网关对照（报障排除家庭内网依据）</div>
          <div v-if="repGW.has_data" class="mono" style="font-size: 13px; color: var(--hn-text-muted); line-height: 1.8">
            <div>采样周期：<b>{{ repGW.cycles }}</b> · 可用率：<b>{{ fmtPct(repGW.availability) }}</b></div>
            <div>网关丢包：<b>{{ fmtPct(repGW.loss_pct) }}</b> · 平均时延：<b>{{ fmtMs(repGW.avg_rtt_ms) }}</b></div>
          </div>
          <div v-else class="panel-subtitle">周期内暂无家庭网关样本。</div>

          <div class="panel-title" style="margin: 12px 0 6px">晚高峰 (19:00~23:00) vs 日间基线</div>
          <div class="mono" style="font-size: 13px; color: var(--hn-text-muted); line-height: 1.8">
            <div>晚高峰：均延 {{ fmtMs(repPeak.peak_avg_rtt_ms) }} · 丢包 {{ fmtPct(repPeak.peak_loss_pct) }}（{{ repPeak.peak_cycles || 0 }} 周期）</div>
            <div>日间段：均延 {{ fmtMs(repPeak.day_avg_rtt_ms) }} · 丢包 {{ fmtPct(repPeak.day_loss_pct) }}（{{ repPeak.day_cycles || 0 }} 周期）</div>
          </div>
        </div>

        <div class="panel panel-tight" style="background: var(--hn-surface-alt)">
          <div class="panel-title" style="margin-bottom: 8px">诊断结论与优化建议</div>
          <ul style="margin: 0; padding-left: 18px; color: var(--hn-text-muted); line-height: 1.75; font-size: 13px">
            <li v-for="(rec, idx) in activeReport.data?.recommendations || []" :key="idx">{{ rec }}</li>
          </ul>
        </div>
      </div>

      <!-- Worst Targets Table -->
      <div v-if="activeReport.data?.worst_targets?.length" class="table-scroll">
        <div class="panel-title" style="margin-bottom: 8px">最差访问目标 Top 5</div>
        <el-table :data="activeReport.data.worst_targets" size="small" stripe>
          <el-table-column prop="name" label="目标名称" min-width="150" />
          <el-table-column prop="group" label="分组" width="120" />
          <el-table-column prop="cycles" label="周期" width="80" />
          <el-table-column label="可用率" width="100">
            <template #default="{ row }"><span class="mono">{{ fmtPct(row.availability) }}</span></template>
          </el-table-column>
          <el-table-column label="丢包率" width="100">
            <template #default="{ row }"><span class="mono">{{ fmtPct(row.loss_pct) }}</span></template>
          </el-table-column>
          <el-table-column label="均延 / P95" width="150">
            <template #default="{ row }"><span class="mono">{{ fmtMs(row.avg_rtt_ms) }} / {{ fmtMs(row.p95_rtt_ms) }}</span></template>
          </el-table-column>
        </el-table>
      </div>
    </section>

    <!-- Historical Reports Archive -->
    <section class="panel">
      <div class="panel-header">
        <div class="panel-title">已生成报告归档</div>
        <div class="toolbar-group">
          <el-radio-group v-model="filterType" size="small" @change="loadReports">
            <el-radio-button value="all">全部</el-radio-button>
            <el-radio-button value="daily">日报</el-radio-button>
            <el-radio-button value="weekly">周报</el-radio-button>
            <el-radio-button value="monthly">月报</el-radio-button>
            <el-radio-button value="isp_ticket">报障报告</el-radio-button>
          </el-radio-group>
          <el-button size="small" @click="downloadQuick('csv')">快速导出当前窗口 CSV</el-button>
        </div>
      </div>
      <div class="table-scroll">
        <el-table :data="reportList" size="small" stripe @row-click="onSelectReport">
          <el-table-column prop="report_code" label="报告编号" width="175">
            <template #default="{ row }"><span class="mono">{{ row.report_code }}</span></template>
          </el-table-column>
          <el-table-column label="类型" width="100">
            <template #default="{ row }">
              <el-tag size="small" :type="row.report_type === 'isp_ticket' ? 'danger' : 'info'">{{ reportTypeLabel(row.report_type) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="title" label="标题" min-width="240" show-overflow-tooltip />
          <el-table-column label="生成时间" width="160">
            <template #default="{ row }"><span class="mono">{{ formatTime(row.generated_at) }}</span></template>
          </el-table-column>
          <el-table-column label="操作" width="190" fixed="right">
            <template #default="{ row }">
              <el-button link size="small" type="primary" @click.stop="onSelectReport(row)">查看</el-button>
              <el-button link size="small" @click.stop="exportByID(row.id, 'html')">HTML</el-button>
              <el-button link size="small" @click.stop="exportByID(row.id, 'pdf')">PDF</el-button>
              <el-button link size="small" @click.stop="exportByID(row.id, 'csv')">CSV</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </section>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { api, ApiError, fmtMs, fmtPct, formatDuration, formatTime } from '@/api/client'
import { useAppStore } from '@/stores/app'

const app = useAppStore()
const filterType = ref('all')
const reportList = ref<any[]>([])
const activeReport = ref<any>(null)
const generating = ref('')
const exportMask = ref(true)

const repSum = computed(() => activeReport.value?.data?.summary || {})
const repDelta = computed(() => activeReport.value?.data?.period_delta || {})
const repSpeed = computed(() => activeReport.value?.data?.speedtest_summary || {})
const repGW = computed(() => activeReport.value?.data?.gateway_control || {})
const repPeak = computed(() => activeReport.value?.data?.evening_peak || {})

function reportTypeLabel(t: string) {
  const m: Record<string, string> = { daily: '日报', weekly: '周报', monthly: '月报', isp_ticket: '运营商报障' }
  return m[t] || t
}

function fmtSigned(v: number | undefined, unit: string) {
  if (v === undefined || v === null || Number.isNaN(v)) return '-'
  return `${v >= 0 ? '+' : ''}${v.toFixed(2)}${unit}`
}

async function loadReports() {
  const res = await api.get<{ reports: any[] }>(`/api/v1/reports?type=${filterType.value}&limit=50`)
  reportList.value = res.reports || []
  if (!activeReport.value && reportList.value.length > 0) {
    activeReport.value = reportList.value[0]
  }
}

async function generate(type: 'daily' | 'weekly' | 'monthly' | 'isp_ticket') {
  generating.value = type
  try {
    const rep = await api.post<any>('/api/v1/reports/generate', { report_type: type })
    activeReport.value = rep
    ElMessage.success(`已生成${reportTypeLabel(type)}：${rep.report_code}`)
    await loadReports()
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '生成报告失败')
  } finally {
    generating.value = ''
  }
}

function onSelectReport(row: any) {
  activeReport.value = row
}

function exportReport(format: 'html' | 'pdf' | 'csv') {
  if (!activeReport.value) return
  exportByID(activeReport.value.id, format)
}

function exportByID(id: number, format: 'html' | 'pdf' | 'csv') {
  window.open(`/api/v1/reports/${id}/export?format=${format}&mask=${exportMask.value}`, '_blank')
}

function downloadQuick(format: 'csv' | 'json') {
  window.open(`/api/v1/reports/export?format=${format}&${app.rangeQuery}`, '_blank')
}

onMounted(loadReports)
</script>
