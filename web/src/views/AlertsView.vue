<template>
  <div class="stack-12">
    <el-alert
      type="info"
      show-icon
      :closable="false"
      title="第一阶段已启用本地 Web 实时告警流（SSE + 故障事件引擎）；Telegram / 企业微信 / Server酱 / Bark / Email / Webhook 外发通道与断网补发队列将在第二阶段交付。"
    />

    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">当前活跃 Web 告警与近期触发记录</div>
        <el-button size="small" @click="load">刷新</el-button>
      </div>
      <el-table v-if="incidents.length" :data="incidents" size="small" stripe>
        <el-table-column prop="event_code" label="编号" width="160">
          <template #default="{ row }"><span class="mono">{{ row.event_code }}</span></template>
        </el-table-column>
        <el-table-column label="状态" width="84">
          <template #default="{ row }">
            <el-tag :type="row.status === 'open' ? 'danger' : 'success'" size="small">
              {{ row.status === 'open' ? '告警中' : '已恢复' }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="title" label="告警内容" min-width="240" />
        <el-table-column label="触发时间" width="160">
          <template #default="{ row }"><span class="mono">{{ formatTime(row.started_at) }}</span></template>
        </el-table-column>
      </el-table>
      <el-empty v-else description="当前无活跃告警" :image-size="60" />
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api, formatTime } from '@/api/client'

const incidents = ref<any[]>([])

async function load() {
  const res = await api.get<{ incidents: any[] }>('/api/v1/incidents?status=all&limit=50')
  incidents.value = res.incidents || []
}

onMounted(load)
</script>
