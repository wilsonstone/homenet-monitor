<template>
  <div class="stack-12" v-loading="loading && !results.length">
    <!-- Top Action & Status Toolbar -->
    <section class="panel panel-tight">
      <div class="toolbar-row">
        <div>
          <div class="panel-title">宽带测速与 Bufferbloat 缓冲膨胀监测</div>
          <div class="panel-subtitle">
            测速期间自动为全站探测打上 <span class="mono">load_test_tag</span> 负载标签，防止主动测速误报为运营商故障 · 自动测速默认关闭
          </div>
        </div>
        <div class="toolbar-group">
          <el-button type="primary" size="small" :loading="runningSpeed" :disabled="runningBB" @click="runTest(false)">
            执行宽带测速
          </el-button>
          <el-button type="warning" size="small" :loading="runningBB" :disabled="runningSpeed" @click="runTest(true)">
            执行 4 阶段 Bufferbloat 测试
          </el-button>
          <el-button size="small" @click="cfgVisible = true">测速与评级配置</el-button>
          <el-button size="small" @click="loadAll">刷新</el-button>
        </div>
      </div>
    </section>

    <!-- Key KPI Strip -->
    <section class="telemetry-strip">
      <div class="telemetry-cell accent-cyan">
        <div class="kpi-label">最近下载速率</div>
        <div class="kpi-value">{{ latestValid ? `${latestValid.download_mbps.toFixed(1)} Mbps` : '-' }}</div>
        <div class="kpi-sub">
          签约 {{ config.contract_down_mbps }} Mbps
          <template v-if="latestValid?.down_compliance_pct != null"> · 达标 {{ latestValid.down_compliance_pct.toFixed(1) }}%</template>
        </div>
      </div>

      <div class="telemetry-cell">
        <div class="kpi-label">最近上传速率</div>
        <div class="kpi-value">{{ latestValid ? `${latestValid.upload_mbps.toFixed(1)} Mbps` : '-' }}</div>
        <div class="kpi-sub">
          签约 {{ config.contract_up_mbps }} Mbps
          <template v-if="latestValid?.up_compliance_pct != null"> · 达标 {{ latestValid.up_compliance_pct.toFixed(1) }}%</template>
        </div>
      </div>

      <div class="telemetry-cell" :class="bbAccent">
        <div class="kpi-label">Bufferbloat 评级</div>
        <div class="kpi-value" :style="{ color: bbColor }">
          {{ latestBB?.bufferbloat_grade || '待测试' }}
        </div>
        <div class="kpi-sub">
          {{ latestBB?.idle_rtt_ms != null ? `空闲 ${latestBB.idle_rtt_ms.toFixed(1)} ms` : '本系统可配置评价标准' }}
        </div>
      </div>

      <div class="telemetry-cell">
        <div class="kpi-label">今日测速流量 / 预算</div>
        <div class="kpi-value kpi-value-md">{{ todayUsageMB.toFixed(1) }} / {{ config.daily_budget_mb }} MB</div>
        <div class="kpi-sub">引擎：{{ providerLabel(config.provider) }} · 并发 {{ config.concurrency }}</div>
      </div>

      <div class="telemetry-cell" :class="config.auto_enabled ? 'accent-ok' : 'accent-dim'">
        <div class="kpi-label">定时自动测速</div>
        <div class="kpi-value kpi-value-md">{{ config.auto_enabled ? '已启用' : '默认关闭' }}</div>
        <div class="kpi-sub">
          {{ config.auto_enabled ? `时段 ${config.schedule_times.join(' / ')} · 高负载>${config.high_load_defer_pct}%避让` : '仅在手动触发时运行' }}
        </div>
      </div>
    </section>

    <!-- Latest Bufferbloat 4-Phase Breakdown & SQM Recommendation -->
    <section v-if="latestBB" class="panel">
      <div class="panel-header">
        <div>
          <div class="panel-title">
            Bufferbloat 缓冲膨胀 4 阶段实测拆解
            <el-tag :type="bbTagType(latestBB.bufferbloat_grade)" size="small">
              评级 {{ latestBB.bufferbloat_grade || '样本不足' }}
            </el-tag>
          </div>
          <div class="panel-subtitle">{{ latestBB.grade_standard_note }}</div>
        </div>
        <span class="panel-subtitle mono">{{ formatTime(latestBB.ts) }}</span>
      </div>

      <div class="bb-phases">
        <div class="bb-phase-cell">
          <div class="kpi-label">1. 空闲基准 RTT</div>
          <div class="kpi-value kpi-value-md">{{ fmtMs(latestBB.idle_rtt_ms) }}</div>
          <div class="kpi-sub">抖动 {{ fmtMs(latestBB.jitter_ms, 2) }} · 丢包 {{ latestBB.loss_pct.toFixed(1) }}%</div>
        </div>
        <div class="bb-phase-cell">
          <div class="kpi-label">2. 下载满载 RTT</div>
          <div class="kpi-value kpi-value-md">{{ fmtMs(latestBB.down_loaded_rtt_ms) }}</div>
          <div class="kpi-sub mono">增量 {{ latestBB.down_delta_ms != null ? `+${latestBB.down_delta_ms.toFixed(1)} ms` : '-' }}</div>
        </div>
        <div class="bb-phase-cell">
          <div class="kpi-label">3. 上传满载 RTT</div>
          <div class="kpi-value kpi-value-md">{{ fmtMs(latestBB.up_loaded_rtt_ms) }}</div>
          <div class="kpi-sub mono">增量 {{ latestBB.up_delta_ms != null ? `+${latestBB.up_delta_ms.toFixed(1)} ms` : '-' }}</div>
        </div>
        <div class="bb-phase-cell">
          <div class="kpi-label">4. 上下行同时满载 RTT</div>
          <div class="kpi-value kpi-value-md">{{ fmtMs(latestBB.bidi_loaded_rtt_ms) }}</div>
          <div class="kpi-sub mono">增量 {{ latestBB.bidi_delta_ms != null ? `+${latestBB.bidi_delta_ms.toFixed(1)} ms` : '-' }}</div>
        </div>
      </div>

      <div v-if="latestBB.sqm_recommendation" class="sqm-note">
        <b>SQM / CAKE / FQ-CoDel 优化建议：</b>{{ latestBB.sqm_recommendation }}
      </div>
    </section>

    <!-- Charts: Speed History Trend + Morning vs Evening Peak Comparison -->
    <div class="grid-2">
      <section class="panel">
        <div class="panel-header">
          <div>
            <div class="panel-title">实测带宽历史趋势（下载 / 上传 Mbps）</div>
            <div class="panel-subtitle">虚线标注您的签约下载带宽（{{ config.contract_down_mbps }} Mbps）</div>
          </div>
        </div>
        <EChartBox v-if="validResults.length" :option="trendOption" height="270px" />
        <el-empty v-else description="暂无测速记录，点击上方「执行宽带测速」开始首次实测" :image-size="56" />
      </section>

      <section class="panel">
        <div class="panel-header">
          <div>
            <div class="panel-title">早高峰 / 日间 / 晚高峰测速对比</div>
            <div class="panel-subtitle">直观对比晚高峰 (19:00~23:00) 是否存在明显带宽缩水</div>
          </div>
        </div>
        <EChartBox v-if="validResults.length" :option="peakOption" height="270px" />
        <el-empty v-else description="累积不同时段测速样本后自动生成对比柱图" :image-size="56" />
      </section>
    </div>

    <!-- Speedtest History Table -->
    <section class="panel">
      <div class="panel-header">
        <div>
          <div class="panel-title">历史测速与 Bufferbloat 记录</div>
          <div class="panel-subtitle">包含负载时延、签约达标率、消耗流量及高负载避让记录</div>
        </div>
      </div>
      <div class="table-scroll">
        <el-table :data="results" size="small" stripe max-height="380">
          <el-table-column label="时间" width="152">
            <template #default="{ row }"><span class="mono">{{ formatTime(row.ts) }}</span></template>
          </el-table-column>
          <el-table-column label="类型 / 时段" width="136">
            <template #default="{ row }">
              <el-tag size="small" :type="row.is_bufferbloat ? 'warning' : 'info'">
                {{ row.is_bufferbloat ? 'Bufferbloat' : (row.trigger_type === 'scheduled' ? '定时' : '手动') }}
              </el-tag>
              <span style="margin-left: 6px; color: var(--hn-text-dim)">{{ periodLabel(row.period_tag) }}</span>
            </template>
          </el-table-column>
          <el-table-column label="引擎 / 服务器" min-width="155" show-overflow-tooltip>
            <template #default="{ row }">
              <span class="mono">{{ row.provider }}</span>
              <span style="margin-left: 6px; color: var(--hn-text-muted)">{{ row.server_name || '-' }}</span>
            </template>
          </el-table-column>
          <el-table-column label="下载 / 达标" width="135">
            <template #default="{ row }">
              <span class="mono">{{ row.download_mbps > 0 ? `${row.download_mbps.toFixed(1)} Mbps` : '-' }}</span>
              <span v-if="row.down_compliance_pct != null" class="mono" style="margin-left: 4px; color: var(--hn-text-dim)">
                ({{ row.down_compliance_pct.toFixed(0) }}%)
              </span>
            </template>
          </el-table-column>
          <el-table-column label="上传 / 达标" width="135">
            <template #default="{ row }">
              <span class="mono">{{ row.upload_mbps > 0 ? `${row.upload_mbps.toFixed(1)} Mbps` : '-' }}</span>
              <span v-if="row.up_compliance_pct != null" class="mono" style="margin-left: 4px; color: var(--hn-text-dim)">
                ({{ row.up_compliance_pct.toFixed(0) }}%)
              </span>
            </template>
          </el-table-column>
          <el-table-column label="空闲 / 满载 RTT" width="150">
            <template #default="{ row }">
              <span class="mono">{{ fmtMs(row.idle_rtt_ms) }} / {{ fmtMs(row.down_loaded_rtt_ms ?? row.bidi_loaded_rtt_ms) }}</span>
            </template>
          </el-table-column>
          <el-table-column label="评级" width="76">
            <template #default="{ row }">
              <el-tag v-if="row.bufferbloat_grade" :type="bbTagType(row.bufferbloat_grade)" size="small">{{ row.bufferbloat_grade }}</el-tag>
              <span v-else class="panel-subtitle">-</span>
            </template>
          </el-table-column>
          <el-table-column label="耗流" width="84">
            <template #default="{ row }">
              <span class="mono">{{ row.bytes_used > 0 ? `${(row.bytes_used / 1048576).toFixed(1)} MB` : '0' }}</span>
            </template>
          </el-table-column>
          <el-table-column label="状态 / 备注" min-width="180" show-overflow-tooltip>
            <template #default="{ row }">
              <span v-if="row.deferred_reason" style="color: var(--hn-warn)">{{ row.deferred_reason }}</span>
              <span v-else-if="row.error_msg" style="color: var(--hn-err)">{{ row.error_msg }}</span>
              <span v-else style="color: var(--hn-ok)">正常完成</span>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </section>

    <!-- Speedtest & Bufferbloat Configuration Dialog -->
    <el-dialog v-model="cfgVisible" title="宽带测速与 Bufferbloat 评价配置" width="640px">
      <el-alert
        type="info"
        :closable="false"
        show-icon
        style="margin-bottom: 14px"
        :title="tools.license_notice || '请遵守各测速工具许可条款'"
      />
      <div style="display: flex; gap: 8px; margin-bottom: 14px; flex-wrap: wrap">
        <el-tag type="success" size="small">内置 HTTP 测速：已就绪</el-tag>
        <el-tag :type="tools.speedtest_cli ? 'success' : 'info'" size="small">
          Speedtest CLI：{{ tools.speedtest_cli ? '已检测到' : '未安装' }}
        </el-tag>
        <el-tag :type="tools.iperf3 ? 'success' : 'info'" size="small">
          iperf3：{{ tools.iperf3 ? '已检测到' : '未安装' }}
        </el-tag>
      </div>

      <el-form :model="cfgForm" label-width="140px" size="small">
        <el-row :gutter="12">
          <el-col :span="12">
            <el-form-item label="签约下载 (Mbps)">
              <el-input-number v-model="cfgForm.contract_down_mbps" :min="1" :max="10000" />
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="签约上传 (Mbps)">
              <el-input-number v-model="cfgForm.contract_up_mbps" :min="1" :max="10000" />
            </el-form-item>
          </el-col>
        </el-row>

        <el-form-item label="测速引擎">
          <el-radio-group v-model="cfgForm.provider">
            <el-radio-button value="http">自定义 HTTP（内置）</el-radio-button>
            <el-radio-button value="speedtest_cli">Speedtest CLI</el-radio-button>
            <el-radio-button value="iperf3">iperf3</el-radio-button>
          </el-radio-group>
        </el-form-item>

        <template v-if="cfgForm.provider === 'http'">
          <el-form-item label="HTTP 下载测速 URL">
            <el-input v-model="cfgForm.download_url" placeholder="https://speed.cloudflare.com/__down?bytes=25000000" />
          </el-form-item>
          <el-form-item label="HTTP 上传测速 URL">
            <el-input v-model="cfgForm.upload_url" placeholder="https://speed.cloudflare.com/__up（可选）" />
          </el-form-item>
        </template>

        <template v-if="cfgForm.provider === 'speedtest_cli'">
          <el-form-item label="指定服务器 ID">
            <el-input v-model="cfgForm.speedtest_server_id" placeholder="留空自动选择（纯数字 ID）" />
          </el-form-item>
        </template>

        <template v-if="cfgForm.provider === 'iperf3'">
          <el-row :gutter="12">
            <el-col :span="14">
              <el-form-item label="iperf3 服务器">
                <el-input v-model="cfgForm.iperf_host" placeholder="例如 iperf.example.com" />
              </el-form-item>
            </el-col>
            <el-col :span="10">
              <el-form-item label="端口">
                <el-input-number v-model="cfgForm.iperf_port" :min="1" :max="65535" />
              </el-form-item>
            </el-col>
          </el-row>
        </template>

        <el-row :gutter="12">
          <el-col :span="12">
            <el-form-item label="并发连接数">
              <el-input-number v-model="cfgForm.concurrency" :min="1" :max="16" />
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="单阶段时长 (秒)">
              <el-input-number v-model="cfgForm.duration_sec" :min="3" :max="20" />
            </el-form-item>
          </el-col>
        </el-row>

        <el-row :gutter="12">
          <el-col :span="12">
            <el-form-item label="每日最大流量 (MB)">
              <el-input-number v-model="cfgForm.daily_budget_mb" :min="50" :max="102400" :step="256" />
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="高负载避让 (%)">
              <el-input-number v-model="cfgForm.high_load_defer_pct" :min="10" :max="95" />
            </el-form-item>
          </el-col>
        </el-row>

        <el-form-item label="延迟基准探测目标">
          <el-input v-model="cfgForm.probe_target_address" placeholder="223.5.5.5" />
        </el-form-item>

        <el-form-item label="启用自动定时测速">
          <el-switch v-model="cfgForm.auto_enabled" />
          <span style="margin-left: 10px; color: var(--hn-text-dim)">默认关闭，启用后按下方时间点执行并受每日流量预算保护</span>
        </el-form-item>

        <el-form-item v-if="cfgForm.auto_enabled" label="定时测速时刻">
          <el-input v-model="scheduleTimesText" placeholder="例如 08:30, 21:00（逗号分隔 HH:MM）" />
        </el-form-item>

        <el-form-item label="Bufferbloat 阈值 (ms)">
          <div style="display: flex; gap: 6px; flex-wrap: wrap; align-items: center">
            <span>A+&lt;</span><el-input-number v-model="cfgForm.bufferbloat_grades.a_plus_max_ms" :min="1" :max="50" :controls="false" style="width: 52px" />
            <span>A&lt;</span><el-input-number v-model="cfgForm.bufferbloat_grades.a_max_ms" :min="2" :max="100" :controls="false" style="width: 52px" />
            <span>B&lt;</span><el-input-number v-model="cfgForm.bufferbloat_grades.b_max_ms" :min="5" :max="200" :controls="false" style="width: 52px" />
            <span>C&lt;</span><el-input-number v-model="cfgForm.bufferbloat_grades.c_max_ms" :min="10" :max="400" :controls="false" style="width: 52px" />
            <span>D&lt;</span><el-input-number v-model="cfgForm.bufferbloat_grades.d_max_ms" :min="20" :max="1000" :controls="false" style="width: 58px" />
          </div>
        </el-form-item>
      </el-form>

      <template #footer>
        <el-button @click="cfgVisible = false">取消</el-button>
        <el-button type="primary" :loading="savingCfg" @click="saveConfig">保存配置</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage } from 'element-plus'
import type { EChartsOption } from 'echarts'
import { api, ApiError, fmtMs, formatTime } from '@/api/client'
import { useAppStore } from '@/stores/app'
import EChartBox from '@/components/EChartBox.vue'

const app = useAppStore()
const loading = ref(false)
const runningSpeed = ref(false)
const runningBB = ref(false)
const savingCfg = ref(false)
const cfgVisible = ref(false)

const results = ref<any[]>([])
const morningVsEvening = ref<any>({})
const todayUsageMB = ref(0)
const tools = ref<any>({})

const config = reactive<any>({
  contract_down_mbps: 300,
  contract_up_mbps: 30,
  provider: 'http',
  download_url: '',
  upload_url: '',
  iperf_host: '',
  iperf_port: 5201,
  speedtest_server_id: '',
  concurrency: 4,
  duration_sec: 8,
  auto_enabled: false,
  schedule_times: ['08:30', '21:00'],
  daily_budget_mb: 2048,
  high_load_defer_pct: 40,
  probe_target_address: '223.5.5.5',
  bufferbloat_grades: { a_plus_max_ms: 5, a_max_ms: 15, b_max_ms: 30, c_max_ms: 60, d_max_ms: 150 },
})

const cfgForm = reactive<any>(JSON.parse(JSON.stringify(config)))
const scheduleTimesText = ref('08:30, 21:00')

const validResults = computed(() => results.value.filter((r) => !r.error_msg && !r.deferred_reason && r.download_mbps > 0))
const latestValid = computed(() => validResults.value[0] || null)
const latestBB = computed(() => results.value.find((r) => r.is_bufferbloat && !r.error_msg && !r.deferred_reason) || null)

const bbColor = computed(() => {
  const g = latestBB.value?.bufferbloat_grade
  if (g === 'A+' || g === 'A') return 'var(--hn-ok)'
  if (g === 'B' || g === 'C') return 'var(--hn-warn)'
  if (g === 'D' || g === 'F') return 'var(--hn-err)'
  return 'var(--hn-text-dim)'
})

const bbAccent = computed(() => {
  const g = latestBB.value?.bufferbloat_grade
  if (g === 'A+' || g === 'A') return 'accent-ok'
  if (g === 'B' || g === 'C') return 'accent-warn'
  if (g === 'D' || g === 'F') return 'accent-err'
  return 'accent-dim'
})

function bbTagType(g: string) {
  if (g === 'A+' || g === 'A') return 'success'
  if (g === 'B' || g === 'C') return 'warning'
  if (g === 'D' || g === 'F') return 'danger'
  return 'info'
}

function providerLabel(p: string) {
  if (p === 'speedtest_cli') return 'Speedtest CLI'
  if (p === 'iperf3') return 'iperf3'
  return 'HTTP 内置'
}

function periodLabel(p: string) {
  const m: Record<string, string> = { morning_peak: '早高峰', daytime: '日间', evening_peak: '晚高峰', night: '夜间' }
  return m[p] || p
}

const trendOption = computed<EChartsOption>(() => {
  const isDark = app.dark
  const textColor = isDark ? '#95a7be' : '#475569'
  const gridColor = isDark ? 'rgba(148,168,198,0.13)' : 'rgba(100,116,139,0.2)'
  const ordered = [...validResults.value].reverse()
  return {
    animation: false,
    grid: { top: 44, left: 52, right: 20, bottom: 28 },
    legend: { top: 0, left: 'center', textStyle: { color: textColor, fontSize: 12 } },
    tooltip: {
      trigger: 'axis',
      backgroundColor: isDark ? '#141c2a' : '#ffffff',
      borderColor: isDark ? '#2c3c54' : '#cbd5e1',
      textStyle: { color: isDark ? '#eef3f9' : '#0c1421', fontSize: 12.5 },
    },
    xAxis: {
      type: 'time',
      axisLabel: { color: textColor, fontSize: 11.5 },
      axisLine: { lineStyle: { color: gridColor } },
    },
    yAxis: {
      type: 'value',
      name: 'Mbps',
      nameTextStyle: { color: textColor, fontSize: 11.5 },
      axisLabel: { color: textColor, fontSize: 11.5 },
      splitLine: { lineStyle: { color: gridColor } },
    },
    series: [
      {
        name: '下载 (Mbps)',
        type: 'line',
        lineStyle: { width: 2, color: isDark ? '#22d3ee' : '#0891b2' },
        itemStyle: { color: isDark ? '#22d3ee' : '#0891b2' },
        markLine: config.contract_down_mbps
          ? { silent: true, symbol: 'none', lineStyle: { type: 'dashed', color: '#95a7be' }, data: [{ yAxis: config.contract_down_mbps, name: '签约下载' }] }
          : undefined,
        data: ordered.map((r) => [r.ts, r.download_mbps]),
      },
      {
        name: '上传 (Mbps)',
        type: 'line',
        lineStyle: { width: 1.8, color: '#10b981' },
        itemStyle: { color: '#10b981' },
        data: ordered.map((r) => [r.ts, r.upload_mbps]),
      },
    ],
  }
})

const peakOption = computed<EChartsOption>(() => {
  const isDark = app.dark
  const textColor = isDark ? '#95a7be' : '#475569'
  const gridColor = isDark ? 'rgba(148,168,198,0.13)' : 'rgba(100,116,139,0.2)'
  const mve = morningVsEvening.value || {}
  const buckets = [
    { label: '早高峰 (07~10时)', data: mve.morning_peak || {} },
    { label: '日间 (10~19时)', data: mve.daytime || {} },
    { label: '晚高峰 (19~23时)', data: mve.evening_peak || {} },
  ]
  return {
    animation: false,
    grid: { top: 44, left: 52, right: 20, bottom: 28 },
    legend: { top: 0, left: 'center', textStyle: { color: textColor, fontSize: 12 } },
    tooltip: {
      trigger: 'axis',
      backgroundColor: isDark ? '#141c2a' : '#ffffff',
      borderColor: isDark ? '#2c3c54' : '#cbd5e1',
      textStyle: { color: isDark ? '#eef3f9' : '#0c1421', fontSize: 12.5 },
    },
    xAxis: {
      type: 'category',
      data: buckets.map((b) => b.label),
      axisLabel: { color: textColor, fontSize: 11.5 },
      axisLine: { lineStyle: { color: gridColor } },
    },
    yAxis: {
      type: 'value',
      name: 'Mbps',
      nameTextStyle: { color: textColor, fontSize: 11.5 },
      axisLabel: { color: textColor, fontSize: 11.5 },
      splitLine: { lineStyle: { color: gridColor } },
    },
    series: [
      {
        name: '平均下载',
        type: 'bar',
        barMaxWidth: 28,
        itemStyle: { color: isDark ? '#22d3ee' : '#0891b2', borderRadius: [3, 3, 0, 0] },
        data: buckets.map((b) => b.data.avg_down_mbps ?? 0),
      },
      {
        name: '平均上传',
        type: 'bar',
        barMaxWidth: 28,
        itemStyle: { color: '#10b981', borderRadius: [3, 3, 0, 0] },
        data: buckets.map((b) => b.data.avg_up_mbps ?? 0),
      },
    ],
  }
})

async function loadAll() {
  loading.value = true
  try {
    const [cfgRes, listRes] = await Promise.all([
      api.get<any>('/api/v1/speedtest/config'),
      api.get<any>('/api/v1/speedtest/results?limit=100'),
    ])
    Object.assign(config, cfgRes.config || {})
    Object.assign(cfgForm, JSON.parse(JSON.stringify(config)))
    scheduleTimesText.value = (config.schedule_times || []).join(', ')
    tools.value = cfgRes.tools || {}
    todayUsageMB.value = listRes.today_usage_mb ?? cfgRes.today_usage_mb ?? 0
    results.value = listRes.results || []
    morningVsEvening.value = listRes.morning_vs_evening || {}
  } finally {
    loading.value = false
  }
}

async function runTest(isBufferbloat: boolean) {
  if (isBufferbloat) runningBB.value = true
  else runningSpeed.value = true
  try {
    const res = await api.post<any>('/api/v1/speedtest/run', { is_bufferbloat: isBufferbloat })
    if (res.error_msg) {
      ElMessage.warning(`测速完成但出现异常：${res.error_msg}`)
    } else if (res.deferred_reason) {
      ElMessage.warning(res.deferred_reason)
    } else if (isBufferbloat) {
      ElMessage.success(`Bufferbloat 测试完成：评级 ${res.bufferbloat_grade || '样本不足'}，下载 ${res.download_mbps.toFixed(1)} Mbps`)
    } else {
      ElMessage.success(`测速完成：下载 ${res.download_mbps.toFixed(1)} Mbps / 上传 ${res.upload_mbps.toFixed(1)} Mbps`)
    }
    await loadAll()
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '执行测速失败')
  } finally {
    runningSpeed.value = false
    runningBB.value = false
  }
}

async function saveConfig() {
  savingCfg.value = true
  try {
    cfgForm.schedule_times = scheduleTimesText.value
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
    await api.put('/api/v1/speedtest/config', cfgForm)
    ElMessage.success('测速与 Bufferbloat 配置已保存')
    cfgVisible.value = false
    await loadAll()
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '保存配置失败')
  } finally {
    savingCfg.value = false
  }
}

onMounted(loadAll)
</script>

<style scoped>
.bb-phases {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 1px;
  background: var(--hn-border);
  border: 1px solid var(--hn-border);
  border-radius: 6px;
  overflow: hidden;
  margin-bottom: 12px;
}

.bb-phase-cell {
  background: var(--hn-surface-alt);
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.sqm-note {
  font-size: 13px;
  color: var(--hn-text-muted);
  padding: 10px 14px;
  border-left: 3px solid var(--hn-accent);
  background: var(--hn-surface-alt);
  border-radius: 0 6px 6px 0;
  line-height: 1.55;
}

@media (max-width: 900px) {
  .bb-phases {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
</style>
