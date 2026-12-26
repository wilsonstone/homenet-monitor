<template>
  <div class="stack-12">
    <div class="panel">
      <div class="panel-header" style="margin-bottom: 0; flex-wrap: wrap">
        <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
          <el-select v-model="filterGroup" clearable placeholder="全部分组" size="small" style="width: 150px">
            <el-option v-for="g in groups" :key="g" :label="g" :value="g" />
          </el-select>
          <el-select v-model="filterType" clearable placeholder="全部探测类型" size="small" style="width: 130px">
            <el-option label="ICMP" value="icmp" />
            <el-option label="TCP" value="tcp" />
            <el-option label="DNS" value="dns" />
            <el-option label="HTTP/HTTPS" value="http" />
          </el-select>
          <el-input v-model="searchKey" clearable placeholder="搜索名称或地址" size="small" style="width: 180px" />
        </div>

        <div style="display: flex; gap: 8px; flex-wrap: wrap">
          <el-button size="small" type="primary" @click="openCreate">新增目标</el-button>
          <el-button size="small" @click="openTemplates">默认模板 / 可达性预检</el-button>
          <el-button size="small" @click="exportCSV">导出 CSV</el-button>
          <el-button size="small" @click="triggerImport">导入 CSV</el-button>
          <input ref="fileInput" type="file" accept=".csv,text/csv" style="display: none" @change="onFileSelected" />
        </div>
      </div>
    </div>

    <div class="panel">
      <el-table :data="filteredTargets" size="small" stripe v-loading="loading">
        <el-table-column label="状态" width="76">
          <template #default="{ row }">
            <span class="status-dot" :class="row.enabled ? (row.latest_status?.status_label || 'pending') : 'pending'" />
            <span style="margin-left: 5px; font-size: 12px">{{ statusText(row) }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="name" label="名称" min-width="150" show-overflow-tooltip>
          <template #default="{ row }">
            <span style="font-weight: 600">{{ row.name }}</span>
            <el-tag v-if="row.is_core" size="small" type="warning" style="margin-left: 4px">核心</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="group_name" label="分组" width="110" />
        <el-table-column label="类型" width="72">
          <template #default="{ row }"><el-tag size="small">{{ row.probe_type.toUpperCase() }}</el-tag></template>
        </el-table-column>
        <el-table-column label="目标地址" min-width="170" show-overflow-tooltip>
          <template #default="{ row }">
            <span class="mono">{{ row.address }}<span v-if="row.port">:{{ row.port }}</span></span>
          </template>
        </el-table-column>
        <el-table-column label="协议/周期" width="106">
          <template #default="{ row }">
            <span class="mono">{{ row.ip_version.toUpperCase() }} · {{ row.interval_sec }}s</span>
          </template>
        </el-table-column>
        <el-table-column label="最近时延 / 丢包" width="136">
          <template #default="{ row }">
            <span class="mono">
              {{ fmtMs(row.latest_status?.latency_ms) }}
              <span v-if="row.latest_status?.loss_rate !== undefined && row.latest_status?.loss_rate !== null">
                · {{ row.latest_status.loss_rate.toFixed(0) }}%
              </span>
            </span>
          </template>
        </el-table-column>
        <el-table-column label="启用" width="68">
          <template #default="{ row }">
            <el-switch :model-value="row.enabled" size="small" @change="(v: any) => toggleTarget(row, Boolean(v))" />
          </template>
        </el-table-column>
        <el-table-column label="操作" width="175" fixed="right">
          <template #default="{ row }">
            <el-button link size="small" type="primary" @click="testNow(row)">测试</el-button>
            <el-button link size="small" @click="openEdit(row)">编辑</el-button>
            <el-popconfirm title="确定删除该探测目标及其历史记录吗？" @confirm="deleteTarget(row.id)">
              <template #reference>
                <el-button link size="small" type="danger">删除</el-button>
              </template>
            </el-popconfirm>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <!-- Create/Edit Dialog -->
    <el-dialog v-model="dialogVisible" :title="editingId ? '编辑探测目标' : '新增探测目标'" width="620px">
      <el-form :model="form" label-width="110px" size="small">
        <el-form-item label="目标名称" required>
          <el-input v-model="form.name" placeholder="例如：阿里公共DNS" />
        </el-form-item>
        <el-form-item label="所属分组">
          <el-select v-model="form.group_name" style="width: 100%">
            <el-option v-for="g in groups" :key="g" :label="g" :value="g" />
          </el-select>
        </el-form-item>
        <el-form-item label="探测类型">
          <el-radio-group v-model="form.probe_type">
            <el-radio-button value="icmp">ICMP</el-radio-button>
            <el-radio-button value="tcp">TCP</el-radio-button>
            <el-radio-button value="dns">DNS</el-radio-button>
            <el-radio-button value="http">HTTP/HTTPS</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <el-form-item label="目标地址" required>
          <el-input v-model="form.address" :placeholder="addressPlaceholder" />
        </el-form-item>

        <el-form-item v-if="form.probe_type === 'tcp' || (form.probe_type === 'dns' && form.dns_protocol !== 'doh')" label="端口">
          <el-input-number v-model="form.port" :min="1" :max="65535" />
        </el-form-item>

        <template v-if="form.probe_type === 'dns'">
          <el-form-item label="DNS 协议">
            <el-radio-group v-model="form.dns_protocol">
              <el-radio-button value="udp">UDP</el-radio-button>
              <el-radio-button value="tcp">TCP</el-radio-button>
              <el-radio-button value="dot">DoT</el-radio-button>
              <el-radio-button value="doh">DoH</el-radio-button>
            </el-radio-group>
          </el-form-item>
          <el-form-item label="查询域名">
            <el-input v-model="form.dns_query_domain" placeholder="www.baidu.com" />
          </el-form-item>
          <el-form-item label="记录类型">
            <el-radio-group v-model="form.dns_record_type">
              <el-radio-button value="A">A (IPv4)</el-radio-button>
              <el-radio-button value="AAAA">AAAA (IPv6)</el-radio-button>
            </el-radio-group>
          </el-form-item>
        </template>

        <template v-if="form.probe_type === 'http'">
          <el-form-item label="请求方式">
            <el-radio-group v-model="form.http_method">
              <el-radio-button value="GET">GET</el-radio-button>
              <el-radio-button value="HEAD">HEAD</el-radio-button>
            </el-radio-group>
          </el-form-item>
          <el-form-item label="期望状态码">
            <el-input-number v-model="form.http_expected_status" :min="0" :max="599" />
            <span style="margin-left: 8px; color: var(--hn-text-dim)">0 表示接受任意 2xx/3xx</span>
          </el-form-item>
        </template>

        <el-form-item label="IP 协议版本">
          <el-radio-group v-model="form.ip_version">
            <el-radio-button value="auto">自动</el-radio-button>
            <el-radio-button value="ipv4">仅 IPv4</el-radio-button>
            <el-radio-button value="ipv6">仅 IPv6</el-radio-button>
          </el-radio-group>
        </el-form-item>

        <el-row :gutter="12">
          <el-col :span="12">
            <el-form-item label="探测周期(秒)">
              <el-input-number v-model="form.interval_sec" :min="1" :max="3600" />
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="超时(毫秒)">
              <el-input-number v-model="form.timeout_ms" :min="200" :max="30000" :step="200" />
            </el-form-item>
          </el-col>
        </el-row>

        <el-row v-if="form.probe_type === 'icmp'" :gutter="12">
          <el-col :span="12">
            <el-form-item label="每周期包数">
              <el-input-number v-model="form.packet_count" :min="1" :max="10" />
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="包间隔(ms)">
              <el-input-number v-model="form.packet_interval_ms" :min="50" :max="2000" :step="50" />
            </el-form-item>
          </el-col>
        </el-row>

        <el-row :gutter="12">
          <el-col :span="12">
            <el-form-item label="指定源 IP">
              <el-input v-model="form.source_ip" placeholder="可选，留空默认" />
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="出口网卡">
              <el-input v-model="form.interface_name" placeholder="可选，如 eth0" />
            </el-form-item>
          </el-col>
        </el-row>

        <el-form-item label="核心/启用">
          <el-checkbox v-model="form.is_core">核心连通性对照目标</el-checkbox>
          <el-checkbox v-model="form.enabled">保存后立即启用</el-checkbox>
        </el-form-item>

        <el-form-item label="备注">
          <el-input v-model="form.description" placeholder="说明该目标的监测用途" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="saveTarget">保存目标</el-button>
      </template>
    </el-dialog>

    <!-- Default Templates & Reachability Check Dialog -->
    <el-dialog v-model="tplVisible" title="默认探测目标模板与可达性验证" width="860px">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px">
        <div class="panel-subtitle">
          检测到默认网关：<span class="mono">{{ detectedGw || '未自动检测到' }}</span>。请先执行可达性验证，按需勾选启用后导入。
        </div>
        <div style="display: flex; gap: 8px">
          <el-button size="small" :loading="verifying" @click="verifyTemplates">执行可达性验证</el-button>
          <el-button size="small" type="primary" :loading="applying" @click="applyTemplates">导入全部模板</el-button>
        </div>
      </div>
      <el-table :data="templates" size="small" max-height="420" stripe>
        <el-table-column prop="name" label="名称" min-width="150" />
        <el-table-column prop="group_name" label="分组" width="110" />
        <el-table-column label="类型" width="66">
          <template #default="{ row }">{{ row.probe_type.toUpperCase() }}</template>
        </el-table-column>
        <el-table-column prop="address" label="地址" min-width="160" show-overflow-tooltip>
          <template #default="{ row }"><span class="mono">{{ row.address }}</span></template>
        </el-table-column>
        <el-table-column label="可达性验证" width="160">
          <template #default="{ row }">
            <template v-if="verifyMap[row.name]">
              <el-tag :type="verifyMap[row.name].reachable ? 'success' : 'danger'" size="small">
                {{ verifyMap[row.name].reachable ? `可达 (${fmtMs(verifyMap[row.name].latency_ms)})` : '不可达' }}
              </el-tag>
            </template>
            <span v-else class="panel-subtitle">未测试</span>
          </template>
        </el-table-column>
        <el-table-column label="导入后启用" width="90">
          <template #default="{ row }"><el-switch v-model="row.enabled" size="small" /></template>
        </el-table-column>
      </el-table>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { api, ApiError, fmtMs } from '@/api/client'

const loading = ref(false)
const targets = ref<any[]>([])
const groups = ref<string[]>([])
const filterGroup = ref('')
const filterType = ref('')
const searchKey = ref('')

const dialogVisible = ref(false)
const editingId = ref<number | null>(null)
const saving = ref(false)

const tplVisible = ref(false)
const detectedGw = ref('')
const templates = ref<any[]>([])
const verifyMap = ref<Record<string, any>>({})
const verifying = ref(false)
const applying = ref(false)
const fileInput = ref<HTMLInputElement | null>(null)

const defaultForm = () => ({
  name: '',
  group_name: '国内互联网',
  probe_type: 'icmp',
  address: '',
  port: 443,
  ip_version: 'ipv4',
  interval_sec: 10,
  timeout_ms: 2000,
  packet_count: 5,
  packet_interval_ms: 200,
  source_ip: '',
  interface_name: '',
  dns_protocol: 'udp',
  dns_query_domain: 'www.baidu.com',
  dns_record_type: 'A',
  http_method: 'GET',
  http_expected_status: 200,
  http_max_bytes: 262144,
  loss_warn_pct: 2,
  latency_warn_ms: 100,
  is_core: false,
  enabled: true,
  description: '',
})

const form = reactive<any>(defaultForm())

const addressPlaceholder = computed(() => {
  if (form.probe_type === 'http') return 'https://www.baidu.com'
  if (form.probe_type === 'dns' && form.dns_protocol === 'doh') return 'https://dns.alidns.com/dns-query'
  return 'IP 地址或域名，例如 223.5.5.5 或 www.baidu.com'
})

const filteredTargets = computed(() => {
  const kw = searchKey.value.trim().toLowerCase()
  return targets.value.filter((t) => {
    if (filterGroup.value && t.group_name !== filterGroup.value) return false
    if (filterType.value && t.probe_type !== filterType.value) return false
    if (kw && !t.name.toLowerCase().includes(kw) && !t.address.toLowerCase().includes(kw)) return false
    return true
  })
})

function statusText(row: any) {
  if (!row.enabled) return '已停用'
  const st = row.latest_status?.status_label
  if (st === 'healthy') return '正常'
  if (st === 'degraded') return '波动'
  if (st === 'down') return '异常'
  return '等待'
}

async function loadTargets() {
  loading.value = true
  try {
    const res = await api.get<{ targets: any[]; groups: string[] }>('/api/v1/targets')
    targets.value = res.targets || []
    groups.value = res.groups || []
  } finally {
    loading.value = false
  }
}

function openCreate() {
  editingId.value = null
  Object.assign(form, defaultForm())
  dialogVisible.value = true
}

function openEdit(row: any) {
  editingId.value = row.id
  Object.assign(form, defaultForm(), row)
  dialogVisible.value = true
}

async function saveTarget() {
  saving.value = true
  try {
    if (editingId.value) {
      await api.put(`/api/v1/targets/${editingId.value}`, form)
      ElMessage.success('探测目标已更新并热重载调度')
    } else {
      await api.post('/api/v1/targets', form)
      ElMessage.success('探测目标已创建并开始探测')
    }
    dialogVisible.value = false
    await loadTargets()
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '保存失败')
  } finally {
    saving.value = false
  }
}

async function toggleTarget(row: any, enabled: boolean) {
  try {
    await api.post(`/api/v1/targets/${row.id}/toggle`, { enabled })
    row.enabled = enabled
    ElMessage.success(enabled ? '目标已启用' : '目标已停用')
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '操作失败')
  }
}

async function deleteTarget(id: number) {
  try {
    await api.del(`/api/v1/targets/${id}`)
    ElMessage.success('已删除目标')
    await loadTargets()
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '删除目标失败')
  }
}

async function testNow(row: any) {
  ElMessage.info(`正在对 ${row.name} 执行实时探测...`)
  try {
    const res = await api.post<any>('/api/v1/targets/test', { id: row.id })
    if (res.reachable) {
      const r = res.result
      const lat = r.avg_rtt ?? r.connect_ms ?? r.latency_ms ?? r.total_ms
      ElMessage.success(`${row.name} 可达！延迟 ${fmtMs(lat)}`)
    } else {
      ElMessage.warning(`${row.name} 不可达：${res.result?.error_msg || '超时或拒绝连接'}`)
    }
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '测试失败')
  }
}

async function openTemplates() {
  const res = await api.get<any>('/api/v1/targets/templates')
  detectedGw.value = res.detected_gateway || ''
  templates.value = res.templates || []
  verifyMap.value = {}
  tplVisible.value = true
}

async function verifyTemplates() {
  verifying.value = true
  try {
    const res = await api.post<{ results: any[] }>('/api/v1/targets/verify-reachability', {
      targets: templates.value,
    })
    const m: Record<string, any> = {}
    for (const r of res.results || []) {
      m[r.name] = r
    }
    verifyMap.value = m
    // Automatically suggest disabling unreachable templates so user can review
    for (const t of templates.value) {
      if (m[t.name] && !m[t.name].reachable) {
        t.enabled = false
      }
    }
    ElMessage.success('可达性预检完成，不可达目标已自动切换为默认停用，可手动调整')
  } finally {
    verifying.value = false
  }
}

async function applyTemplates() {
  applying.value = true
  try {
    const res = await api.post<any>('/api/v1/targets/templates/apply', { templates: templates.value })
    ElMessage.success(`已导入 ${res.created} 个目标（跳过重复 ${res.skipped} 个）`)
    tplVisible.value = false
    await loadTargets()
  } finally {
    applying.value = false
  }
}

function exportCSV() {
  window.open('/api/v1/targets/export.csv', '_blank')
}

function triggerImport() {
  fileInput.value?.click()
}

async function onFileSelected(ev: Event) {
  const input = ev.target as HTMLInputElement
  const file = input.files?.[0]
  if (!file) return
  const text = await file.text()
  try {
    const res = await api.postRaw<{ imported: number; errors: string[] }>('/api/v1/targets/import.csv', text)
    ElMessage.success(`CSV 导入完成：新增 ${res.imported} 条` + (res.errors?.length ? `，失败 ${res.errors.length} 条` : ''))
    await loadTargets()
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '导入失败')
  } finally {
    input.value = ''
  }
}

onMounted(loadTargets)
</script>
