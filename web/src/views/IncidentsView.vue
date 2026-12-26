<template>
  <div class="stack-12">
    <div class="panel">
      <div class="panel-header" style="margin-bottom: 0">
        <div style="display: flex; align-items: center; gap: 10px">
          <span class="panel-title">故障事件中心</span>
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
        <el-table-column label="级别" width="78">
          <template #default="{ row }">
            <el-tag :type="row.severity === 'critical' ? 'danger' : 'warning'" size="small">{{ row.severity }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="likely_layer" label="疑似故障层级" width="170" />
        <el-table-column prop="title" label="事件标题" min-width="200" />
        <el-table-column label="置信度" width="76">
          <template #default="{ row }"><span class="mono">{{ row.confidence }}%</span></template>
        </el-table-column>
        <el-table-column label="开始时间" width="155">
          <template #default="{ row }"><span class="mono">{{ formatTime(row.started_at) }}</span></template>
        </el-table-column>
        <el-table-column label="持续时长" width="100">
          <template #default="{ row }">{{ formatDuration(row.duration_sec) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="140" fixed="right">
          <template #default="{ row }">
            <el-button link size="small" type="primary" @click="selected = row">诊断详情</el-button>
            <el-button v-if="row.status === 'open'" link size="small" type="success" @click="resolveIncident(row.id)">标记恢复</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <el-drawer v-model="drawerOpen" title="故障诊断依据与详情" size="520px">
      <template v-if="selected">
        <el-descriptions :column="1" border size="small">
          <el-descriptions-item label="事件编号"><span class="mono">{{ selected.event_code }}</span></el-descriptions-item>
          <el-descriptions-item label="疑似层级">{{ selected.likely_layer }}</el-descriptions-item>
          <el-descriptions-item label="影响范围">{{ selected.scope }}</el-descriptions-item>
          <el-descriptions-item label="推测置信度"><span class="mono">{{ selected.confidence }}%</span>（仅供参考，非已确认根因）</el-descriptions-item>
          <el-descriptions-item label="诊断摘要">{{ selected.summary }}</el-descriptions-item>
          <el-descriptions-item label="开始 / 恢复">
            <span class="mono">{{ formatTime(selected.started_at) }}</span> /
            <span class="mono">{{ selected.resolved_at ? formatTime(selected.resolved_at) : '进行中' }}</span>
          </el-descriptions-item>
        </el-descriptions>

        <h4 style="margin: 16px 0 6px">判断依据</h4>
        <ul style="margin: 0; padding-left: 18px; color: var(--hn-text-muted)">
          <li v-for="(ev, i) in selected.evidence" :key="i">{{ ev }}</li>
        </ul>

        <h4 style="margin: 16px 0 6px">反向证据</h4>
        <ul v-if="selected.counter_evidence?.length" style="margin: 0; padding-left: 18px; color: var(--hn-text-muted)">
          <li v-for="(ev, i) in selected.counter_evidence" :key="i">{{ ev }}</li>
        </ul>
        <div v-else class="panel-subtitle">暂无反向证据</div>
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

const drawerOpen = computed({
  get: () => selected.value !== null,
  set: (v: boolean) => { if (!v) selected.value = null },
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
