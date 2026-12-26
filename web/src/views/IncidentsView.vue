<template>
  <div class="stack-12">
    <div class="panel">
      <div class="panel-header" style="margin-bottom: 0; flex-wrap: wrap">
        <div style="display: flex; align-items: center; gap: 10px">
          <span class="panel-title">故障诊断与现场取证中心（L1~L7 12 场景规则引擎）</span>
          <el-radio-group v-model="statusFilter" size="small" @change="load">
            <el-radio-button value="all">全部</el-radio-button>
            <el-radio-button value="open">进行中</el-radio-button>
            <el-radio-button value="resolved">已恢复</el-radio-button>
          </el-radio-group>
        </div>
        <el-button size="small" @click="load">刷新</el-button>
      </div>
    </div>

    <div class="panel">
      <el-table :data="incidents" size="small" stripe v-loading="loading">
        <el-table-column prop="event_code" label="事件编号" width="158">
          <template #default="{ row }"><span class="mono">{{ row.event_code }}</span></template>
        </el-table-column>
        <el-table-column label="状态" width="76">
          <template #default="{ row }">
            <el-tag :type="row.status === 'open' ? 'danger' : 'success'" size="small">
              {{ row.status === 'open' ? '进行中' : '已恢复' }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="级别" width="76">
          <template #default="{ row }">
            <el-tag :type="row.severity === 'critical' ? 'danger' : row.severity === 'warning' ? 'warning' : 'info'" size="small">
              {{ row.severity }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="likely_layer" label="疑似故障层级" width="175" show-overflow-tooltip />
        <el-table-column prop="title" label="诊断标题（推测）" min-width="200" show-overflow-tooltip />
        <el-table-column label="置信度" width="72">
          <template #default="{ row }"><span class="mono">{{ row.confidence }}%</span></template>
        </el-table-column>
        <el-table-column label="取证包" width="78">
          <template #default="{ row }">
            <el-tag v-if="row.has_forensics" type="success" size="small">已留存</el-tag>
            <span v-else class="panel-subtitle">未采</span>
          </template>
        </el-table-column>
        <el-table-column label="开始时间" width="152">
          <template #default="{ row }"><span class="mono">{{ formatTime(row.started_at) }}</span></template>
        </el-table-column>
        <el-table-column label="持续" width="88">
          <template #default="{ row }">{{ formatDuration(row.duration_sec) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="165" fixed="right">
          <template #default="{ row }">
            <el-button link size="small" type="primary" @click="openDetail(row)">诊断与取证</el-button>
            <el-button v-if="row.status === 'open'" link size="small" type="success" @click="resolveIncident(row.id)">标记恢复</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <el-drawer v-model="drawerOpen" title="故障诊断依据、现场取证与报告导出" size="640px">
      <template v-if="selected">
        <!-- Export & Forensics Action Bar -->
        <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; margin-bottom: 12px">
          <el-checkbox v-model="exportMask" size="small">导出默认脱敏（隐藏公网/内网敏感地址段与 MAC）</el-checkbox>
          <div style="display: flex; gap: 6px; flex-wrap: wrap">
            <el-button size="small" :loading="capturing" @click="captureForensics">采集/刷新现场</el-button>
            <el-button size="small" type="primary" @click="exportBundle('html')">导出 HTML</el-button>
            <el-button size="small" @click="exportBundle('pdf')">导出 PDF</el-button>
            <el-button size="small" @click="exportBundle('csv')">导出 CSV</el-button>
          </div>
        </div>

        <el-descriptions :column="2" border size="small">
          <el-descriptions-item label="事件编号"><span class="mono">{{ selected.event_code }}</span></el-descriptions-item>
          <el-descriptions-item label="疑似层级">{{ selected.likely_layer }}</el-descriptions-item>
          <el-descriptions-item label="影响范围" :span="2">{{ selected.scope }}</el-descriptions-item>
          <el-descriptions-item label="推测置信度" :span="2">
            <span class="mono">{{ selected.confidence }}%</span>（规则引擎推测，不代表已确认最终根因）
          </el-descriptions-item>
          <el-descriptions-item label="诊断摘要" :span="2">{{ selected.summary }}</el-descriptions-item>
          <el-descriptions-item label="开始 / 恢复" :span="2">
            <span class="mono">{{ formatTime(selected.started_at) }}</span> →
            <span class="mono">{{ selected.resolved_at ? formatTime(selected.resolved_at) : '进行中' }}</span>
            （{{ formatDuration(selected.duration_sec) }}）
          </el-descriptions-item>
        </el-descriptions>

        <h4 class="sec-h">判断依据</h4>
        <ul class="sec-list">
          <li v-for="(ev, i) in selected.evidence" :key="i">{{ ev }}</li>
        </ul>

        <h4 class="sec-h">反向证据</h4>
        <ul v-if="selected.counter_evidence?.length" class="sec-list">
          <li v-for="(ev, i) in selected.counter_evidence" :key="i">{{ ev }}</li>
        </ul>
        <div v-else class="panel-subtitle">暂无反向证据</div>

        <h4 class="sec-h">建议排查步骤</h4>
        <ol v-if="selected.troubleshooting_steps?.length" class="sec-list">
          <li v-for="(step, i) in selected.troubleshooting_steps" :key="i">{{ step }}</li>
        </ol>
        <div v-else class="panel-subtitle">暂无附加步骤</div>

        <h4 class="sec-h">故障现场取证快照</h4>
        <div v-if="forensics" class="forensics-box">
          <el-descriptions :column="2" border size="small">
            <el-descriptions-item label="取证时间"><span class="mono">{{ formatTime(forensics.captured_at) }}</span></el-descriptions-item>
            <el-descriptions-item label="IPv4 / IPv6 连通">
              <el-tag :type="forensics.ipv4_ok ? 'success' : 'danger'" size="small" style="margin-right: 4px">IPv4: {{ forensics.ipv4_ok ? '通' : '断' }}</el-tag>
              <el-tag :type="forensics.ipv6_ok ? 'success' : 'info'" size="small">IPv6: {{ forensics.ipv6_ok ? '通' : '断/无' }}</el-tag>
            </el-descriptions-item>
            <el-descriptions-item label="默认网关对照" :span="2">
              <span class="mono">
                {{ forensics.gateway_status?.gateway_ip || '未识别' }} ·
                可达={{ forensics.gateway_status?.reachable ? '是' : '否' }} ·
                丢包={{ forensics.gateway_status?.loss_rate ?? '-' }}%
              </span>
            </el-descriptions-item>
            <el-descriptions-item label="前后监测留存" :span="2">
              <span class="mono">
                故障前15分钟: {{ forensics.pre_metrics_count }} 条 |
                故障期间高频: {{ forensics.during_metrics_count }} 条 |
                恢复后15分钟: {{ forensics.post_metrics_count }} 条
              </span>
            </el-descriptions-item>
            <el-descriptions-item label="现场 MTR 路径" :span="2">
              <span class="mono">已留存 {{ forensics.mtr_traces?.length || 0 }} 条 MTR 追踪记录</span>
            </el-descriptions-item>
          </el-descriptions>
        </div>
        <el-empty v-else description="尚未生成现场取证快照，可点击上方「采集/刷新现场」立即取证" :image-size="48" />
      </template>
    </el-drawer>
  </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
import { api, ApiError, formatDuration, formatTime } from '@/api/client'
import { useAppStore } from '@/stores/app'

const app = useAppStore()
const loading = ref(false)
const statusFilter = ref('all')
const incidents = ref<any[]>([])
const selected = ref<any>(null)
const forensics = ref<any>(null)
const capturing = ref(false)
const exportMask = ref(true)

const drawerOpen = computed({
  get: () => selected.value !== null,
  set: (v: boolean) => {
    if (!v) {
      selected.value = null
      forensics.value = null
    }
  },
})

async function load() {
  loading.value = true
  try {
    const res = await api.get<{ incidents: any[] }>(`/api/v1/incidents?status=${statusFilter.value}&limit=100`)
    incidents.value = res.incidents || []
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '加载故障事件失败')
  } finally {
    loading.value = false
  }
}

async function openDetail(row: any) {
  selected.value = row
  forensics.value = null
  try {
    const res = await api.get<any>(`/api/v1/incidents/${row.id}/forensics`)
    if (res.incident) selected.value = res.incident
    forensics.value = res.forensics || null
  } catch {
    // Non-fatal
  }
}

async function captureForensics() {
  if (!selected.value) return
  capturing.value = true
  try {
    forensics.value = await api.post<any>(`/api/v1/incidents/${selected.value.id}/forensics/capture`)
    ElMessage.success('故障现场取证快照已更新')
    await load()
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '现场采集失败')
  } finally {
    capturing.value = false
  }
}

function exportBundle(format: 'html' | 'pdf' | 'csv') {
  if (!selected.value) return
  window.open(`/api/v1/incidents/${selected.value.id}/export?format=${format}&mask=${exportMask.value}`, '_blank')
}

async function resolveIncident(id: number) {
  try {
    await api.post(`/api/v1/incidents/${id}/resolve`)
    ElMessage.success('已标记为恢复')
    await load()
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '操作失败')
  }
}

let sseDebounce: number | null = null
onMounted(load)
onBeforeUnmount(() => {
  if (sseDebounce) clearTimeout(sseDebounce)
})
watch(() => app.liveTick, () => {
  if (sseDebounce) return
  sseDebounce = window.setTimeout(() => {
    sseDebounce = null
    load()
  }, 5000)
})
</script>

<style scoped>
.sec-h {
  margin: 16px 0 8px;
  font-size: 14px;
  font-weight: 600;
  color: var(--hn-text);
}
.sec-list {
  margin: 0;
  padding-left: 18px;
  color: var(--hn-text-muted);
  line-height: 1.75;
  font-size: 13px;
}
</style>
