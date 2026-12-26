<template>
  <div class="stack-12">
    <!-- Self-Monitoring KPIs -->
    <div class="panel">
      <div class="panel-header">
        <div>
          <div class="panel-title">探针系统自监控（防止探针自身异常误判为宽带故障）</div>
          <div class="panel-subtitle">
            系统：{{ sysInfo?.os }}/{{ sysInfo?.arch }} · 监听地址：<span class="mono">{{ sysInfo?.listen_addr }}</span> ·
            默认网关：<span class="mono">{{ sysInfo?.detected_gateway || '未自动识别' }}</span>
          </div>
        </div>
        <el-button size="small" @click="load">刷新自监控</el-button>
      </div>

      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-label">进程 CPU 占用</div>
          <div class="kpi-value">{{ selfCur ? `${selfCur.cpu_pct.toFixed(2)}%` : '—' }}</div>
          <div class="kpi-sub">目标：空闲 &lt; 5%</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">进程内存占用</div>
          <div class="kpi-value">{{ selfCur ? `${selfCur.mem_rss_mb.toFixed(1)} MB` : '—' }}</div>
          <div class="kpi-sub">Goroutines: {{ selfCur?.goroutines ?? 0 }}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">SQLite DB 大小</div>
          <div class="kpi-value">{{ selfCur ? `${selfCur.db_size_mb.toFixed(2)} MB` : '—' }}</div>
          <div class="kpi-sub">磁盘剩余 {{ selfCur ? `${selfCur.disk_free_gb.toFixed(1)} GB` : '—' }}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">探测成功率 / 调度延迟</div>
          <div class="kpi-value">{{ selfCur ? `${selfCur.probe_success_rate.toFixed(1)}%` : '—' }}</div>
          <div class="kpi-sub">平均调度延迟 {{ selfCur ? `${selfCur.schedule_lag_ms.toFixed(1)} ms` : '—' }}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">写入队列深度 / 运行时长</div>
          <div class="kpi-value">{{ selfCur?.probe_queue_depth ?? 0 }}</div>
          <div class="kpi-sub">已运行 {{ formatDuration(selfCur?.uptime_sec ?? 0) }}</div>
        </div>
      </div>
    </div>

    <div class="grid-2">
      <!-- Data Retention Policy -->
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">数据保留与自动清理策略</div>
          <el-button size="small" :loading="cleaning" @click="runRetention">立即执行聚合与清理</el-button>
        </div>
        <el-form :model="retention" label-width="150px" size="small">
          <el-form-item label="高频原始数据 (天)">
            <el-input-number v-model="retention.raw_days" :min="1" :max="90" />
          </el-form-item>
          <el-form-item label="1分钟聚合数据 (天)">
            <el-input-number v-model="retention.rollup_1m_days" :min="7" :max="365" />
          </el-form-item>
          <el-form-item label="5分钟聚合数据 (天)">
            <el-input-number v-model="retention.rollup_5m_days" :min="30" :max="1095" />
          </el-form-item>
          <el-form-item label="1小时聚合数据 (天)">
            <el-input-number v-model="retention.rollup_1h_days" :min="90" :max="3650" />
          </el-form-item>
          <el-form-item label="故障事件数据 (天)">
            <el-input-number v-model="retention.incidents_days" :min="30" :max="1825" />
          </el-form-item>
          <el-form-item>
            <el-button type="primary" :loading="savingRet" @click="saveRetention">保存保留策略</el-button>
          </el-form-item>
        </el-form>
      </div>

      <!-- Backup & Password -->
      <div class="stack-12">
        <div class="panel">
          <div class="panel-header">
            <div class="panel-title">数据库热备份（SQLite VACUUM INTO）</div>
            <el-button size="small" type="primary" :loading="backingUp" @click="createBackup">立即热备份</el-button>
          </div>
          <el-table v-if="backups.length" :data="backups" size="small" max-height="150">
            <el-table-column prop="filename" label="备份文件名">
              <template #default="{ row }"><span class="mono">{{ row.filename }}</span></template>
            </el-table-column>
            <el-table-column label="大小" width="90">
              <template #default="{ row }"><span class="mono">{{ (row.size_bytes / 1024).toFixed(1) }} KB</span></template>
            </el-table-column>
          </el-table>
          <div v-else class="panel-subtitle">暂无本地热备份文件</div>
        </div>

        <div class="panel">
          <div class="panel-header">
            <div class="panel-title">修改管理员密码</div>
          </div>
          <el-form :model="pwdForm" label-width="90px" size="small">
            <el-form-item label="原密码">
              <el-input v-model="pwdForm.old_password" type="password" show-password />
            </el-form-item>
            <el-form-item label="新密码">
              <el-input v-model="pwdForm.new_password" type="password" show-password placeholder="至少 8 位" />
            </el-form-item>
            <el-form-item>
              <el-button type="primary" @click="changePwd">更新密码</el-button>
            </el-form-item>
          </el-form>
        </div>
      </div>
    </div>

    <!-- Local Network Interfaces -->
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">本机网络接口信息</div>
      </div>
      <el-table :data="sysInfo?.interfaces || []" size="small" stripe>
        <el-table-column prop="name" label="网卡" width="110">
          <template #default="{ row }"><span class="mono">{{ row.name }}</span></template>
        </el-table-column>
        <el-table-column prop="mac" label="MAC" width="150">
          <template #default="{ row }"><span class="mono">{{ row.mac || '-' }}</span></template>
        </el-table-column>
        <el-table-column prop="mtu" label="MTU" width="76" />
        <el-table-column label="IPv4 地址" min-width="180">
          <template #default="{ row }"><span class="mono">{{ row.ipv4s?.join(', ') || '-' }}</span></template>
        </el-table-column>
        <el-table-column label="IPv6 地址" min-width="220" show-overflow-tooltip>
          <template #default="{ row }"><span class="mono">{{ row.ipv6s?.join(', ') || '-' }}</span></template>
        </el-table-column>
      </el-table>
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { api, ApiError, formatDuration } from '@/api/client'

const sysInfo = ref<any>(null)
const selfCur = ref<any>(null)
const backups = ref<any[]>([])
const savingRet = ref(false)
const cleaning = ref(false)
const backingUp = ref(false)

const retention = reactive({
  raw_days: 7,
  rollup_1m_days: 90,
  rollup_5m_days: 365,
  rollup_1h_days: 1095,
  rollup_1d_days: 0,
  incidents_days: 365,
})

const pwdForm = reactive({
  old_password: '',
  new_password: '',
})

async function load() {
  const [info, sm, setRes, bakRes] = await Promise.all([
    api.get<any>('/api/v1/system/info'),
    api.get<any>('/api/v1/system/selfmon?range=1h'),
    api.get<any>('/api/v1/system/settings'),
    api.get<{ backups: any[] }>('/api/v1/system/backups'),
  ])
  sysInfo.value = info
  selfCur.value = sm.current
  backups.value = bakRes.backups || []
  if (setRes.retention) {
    Object.assign(retention, setRes.retention)
  }
}

async function saveRetention() {
  savingRet.value = true
  try {
    await api.put('/api/v1/system/settings', { retention })
    ElMessage.success('保留策略已保存')
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '保存保留策略失败')
  } finally {
    savingRet.value = false
  }
}

async function runRetention() {
  cleaning.value = true
  try {
    const res = await api.post<any>('/api/v1/system/retention/run')
    ElMessage.success(`聚合与维护完成：清理过期记录 ${res.deleted_rows} 行，当前 DB ${res.db_size_mb.toFixed(2)} MB`)
    await load()
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '维护执行失败')
  } finally {
    cleaning.value = false
  }
}

async function createBackup() {
  backingUp.value = true
  try {
    const res = await api.post<any>('/api/v1/system/backup')
    ElMessage.success(`热备份完成：${res.filename}`)
    await load()
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '热备份失败')
  } finally {
    backingUp.value = false
  }
}

async function changePwd() {
  try {
    await api.post('/api/v1/auth/password', pwdForm)
    ElMessage.success('管理员密码已修改')
    pwdForm.old_password = ''
    pwdForm.new_password = ''
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '修改失败')
  }
}

onMounted(load)
</script>
