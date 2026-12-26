<template>
  <div class="stack-12">
    <!-- Section 1: Public IP & CGNAT Monitoring -->
    <section class="panel">
      <div class="panel-header">
        <div>
          <div class="panel-title">公网 IPv4 / IPv6 与疑似 CGNAT 监测</div>
          <div class="panel-subtitle">{{ pubStatus?.privacy_notice || '外部 IP 查询服务可随时自定义或关闭' }}</div>
        </div>
        <div class="toolbar-group">
          <el-button size="small" type="primary" :loading="checkingIP" @click="checkPublicIP">立即检测公网 IP</el-button>
          <el-button size="small" @click="pubCfgVisible = true">查询服务配置</el-button>
        </div>
      </div>

      <div class="telemetry-strip" style="margin-bottom: 12px">
        <div class="telemetry-cell accent-cyan">
          <div class="kpi-label">当前公网 IPv4</div>
          <div class="kpi-value kpi-value-md">{{ pubLatest?.ipv4 || '未获取到' }}</div>
          <div class="kpi-sub">路由 WAN：{{ pubLatest?.router_wan_ip || '未读取' }}</div>
        </div>
        <div class="telemetry-cell">
          <div class="kpi-label">当前公网 IPv6</div>
          <div class="kpi-value kpi-value-md" style="font-size: 15px; word-break: break-all">{{ pubLatest?.ipv6 || '无 / 未获取到' }}</div>
          <div class="kpi-sub">检测时间 {{ formatTime(pubLatest?.ts) }}</div>
        </div>
        <div class="telemetry-cell">
          <div class="kpi-label">ASN / 运营商 / 归属地</div>
          <div class="kpi-value kpi-value-md">{{ pubLatest ? `${pubLatest.asn || '未知'} ${pubLatest.isp || ''}` : '-' }}</div>
          <div class="kpi-sub">归属地：{{ pubLatest?.geo || '未知' }}</div>
        </div>
        <div class="telemetry-cell" :class="cgnatAccent">
          <div class="kpi-label">疑似 CGNAT 判断</div>
          <div class="kpi-value kpi-value-md" :style="{ color: cgnatColor }">{{ cgnatLabel(pubLatest?.cgnat_status) }}</div>
          <div class="kpi-sub" :title="pubLatest?.cgnat_reason">{{ pubLatest?.cgnat_reason || '尚未检测' }}</div>
        </div>
      </div>

      <div v-if="pubHistory.length" class="table-scroll">
        <el-table :data="pubHistory.slice(0, 12)" size="small" stripe max-height="220">
          <el-table-column label="时间" width="152">
            <template #default="{ row }"><span class="mono">{{ formatTime(row.ts) }}</span></template>
          </el-table-column>
          <el-table-column label="公网 IPv4" min-width="140">
            <template #default="{ row }">
              <span class="mono">{{ row.ipv4 || '-' }}</span>
              <el-tag v-if="row.ipv4_changed" size="small" type="warning" style="margin-left: 6px">变更</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="公网 IPv6" min-width="180" show-overflow-tooltip>
            <template #default="{ row }">
              <span class="mono">{{ row.ipv6 || '-' }}</span>
              <el-tag v-if="row.ipv6_changed" size="small" type="warning" style="margin-left: 6px">变更</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="CGNAT 结论" width="130">
            <template #default="{ row }">
              <el-tag size="small" :type="cgnatTagType(row.cgnat_status)">{{ cgnatLabel(row.cgnat_status) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="query_sources" label="查询来源" min-width="160" show-overflow-tooltip>
            <template #default="{ row }"><span class="mono">{{ row.query_sources || '-' }}</span></template>
          </el-table-column>
        </el-table>
      </div>
    </section>

    <!-- Section 2: SNMP Network Devices & OpenWrt/iStoreOS -->
    <section class="panel">
      <div class="panel-header">
        <div>
          <div class="panel-title">网络设备 SNMP 只读监测（路由器 / 交换机 / OpenWrt / iStoreOS）</div>
          <div class="panel-subtitle">优先采集 IF-MIB::ifXTable 64 位计数器，正确处理设备重启、计数器回绕、清零与接口索引变化；无 SNMP 设备时平台照常独立运行</div>
        </div>
        <div class="toolbar-group">
          <el-select v-if="devices.length" v-model="selectedDevId" size="small" style="width: 210px" @change="loadSNMPMetrics">
            <el-option v-for="d in devices" :key="d.id" :label="`${d.name} (${d.host})`" :value="d.id" />
          </el-select>
          <el-button size="small" type="primary" @click="openNewDevice">新增 SNMP 设备</el-button>
          <el-button size="small" @click="loadDevices">刷新</el-button>
        </div>
      </div>

      <template v-if="devices.length">
        <div class="table-scroll" style="margin-bottom: 14px">
          <el-table :data="devices" size="small" stripe @row-click="onSelectDevice">
            <el-table-column prop="name" label="设备名称" min-width="140" />
            <el-table-column label="地址 / 协议" width="165">
              <template #default="{ row }"><span class="mono">{{ row.host }}:{{ row.port }} ({{ row.version }})</span></template>
            </el-table-column>
            <el-table-column label="适配类型" width="105">
              <template #default="{ row }"><el-tag size="small">{{ row.device_type }}</el-tag></template>
            </el-table-column>
            <el-table-column label="CPU / 内存" width="125">
              <template #default="{ row }">
                <span class="mono">
                  {{ row.latest_sample?.cpu_pct != null ? `${row.latest_sample.cpu_pct.toFixed(0)}%` : '-' }} /
                  {{ row.latest_sample?.mem_pct != null ? `${row.latest_sample.mem_pct.toFixed(0)}%` : '-' }}
                </span>
              </template>
            </el-table-column>
            <el-table-column label="运行时长" width="115">
              <template #default="{ row }">{{ formatDuration(row.latest_sample?.uptime_sec || 0) }}</template>
            </el-table-column>
            <el-table-column label="最近状态" min-width="160" show-overflow-tooltip>
              <template #default="{ row }">
                <span v-if="row.last_error" style="color: var(--hn-err)">{{ row.last_error }}</span>
                <span v-else-if="row.last_polled_at" style="color: var(--hn-ok)">正常 ({{ formatTime(row.last_polled_at) }})</span>
                <span v-else class="panel-subtitle">等待首次采集</span>
              </template>
            </el-table-column>
            <el-table-column label="操作" width="180" fixed="right">
              <template #default="{ row }">
                <el-button link size="small" type="primary" @click.stop="testDevice(row)">测试采集</el-button>
                <el-button link size="small" @click.stop="editDevice(row)">编辑</el-button>
                <el-popconfirm title="确定删除该 SNMP 设备吗？" @confirm="deleteDevice(row.id)">
                  <template #reference>
                    <el-button link size="small" type="danger" @click.stop>删除</el-button>
                  </template>
                </el-popconfirm>
              </template>
            </el-table-column>
          </el-table>
        </div>

        <template v-if="activeDevice">
          <div class="grid-2" style="margin-bottom: 14px">
            <div class="panel panel-tight" style="background: var(--hn-surface-alt)">
              <div class="panel-header" style="margin-bottom: 8px">
                <div class="panel-title">WAN 实时上下行速率趋势（{{ activeDevice.name }}）</div>
              </div>
              <EChartBox v-if="wanSeries.length" :option="wanChartOption" height="230px" />
              <el-empty v-else description="等待该设备产生至少两个 SNMP 采样周期以计算 64 位计数器速率" :image-size="48" />
            </div>

            <div class="panel panel-tight" style="background: var(--hn-surface-alt)">
              <div class="panel-header" style="margin-bottom: 8px">
                <div class="panel-title">设备系统摘要</div>
              </div>
              <el-descriptions :column="2" border size="small">
                <el-descriptions-item label="系统名称"><span class="mono">{{ activeDevice.sys_name || '-' }}</span></el-descriptions-item>
                <el-descriptions-item label="运行时间">{{ formatDuration(activeDevice.latest_sample?.uptime_sec || 0) }}</el-descriptions-item>
                <el-descriptions-item label="CPU 使用率"><span class="mono">{{ activeDevice.latest_sample?.cpu_pct != null ? `${activeDevice.latest_sample.cpu_pct.toFixed(1)}%` : '-' }}</span></el-descriptions-item>
                <el-descriptions-item label="内存使用率"><span class="mono">{{ activeDevice.latest_sample?.mem_pct != null ? `${activeDevice.latest_sample.mem_pct.toFixed(1)}%` : '-' }}</span></el-descriptions-item>
                <el-descriptions-item label="SNMP WAN IP"><span class="mono">{{ activeDevice.latest_sample?.wan_ip || '-' }}</span></el-descriptions-item>
                <el-descriptions-item label="轮询周期"><span class="mono">{{ activeDevice.poll_interval_sec }}s</span></el-descriptions-item>
                <el-descriptions-item label="sysDescr" :span="2">
                  <span class="mono" style="font-size: 12px">{{ activeDevice.sys_descr || '尚未采集' }}</span>
                </el-descriptions-item>
              </el-descriptions>
            </div>
          </div>

          <div class="table-scroll">
            <el-table :data="activeDevice.interfaces || []" size="small" stripe>
              <el-table-column prop="if_name" label="接口名称" min-width="120">
                <template #default="{ row }"><span class="mono">{{ row.if_name }}</span></template>
              </el-table-column>
              <el-table-column label="角色" width="76">
                <template #default="{ row }">
                  <el-tag size="small" :type="row.role === 'wan' ? 'primary' : row.role === 'lan' ? 'success' : 'info'">
                    {{ row.role.toUpperCase() }}
                  </el-tag>
                </template>
              </el-table-column>
              <el-table-column label="状态" width="76">
                <template #default="{ row }">
                  <el-tag size="small" :type="row.oper_status === 'up' ? 'success' : 'danger'">{{ row.oper_status.toUpperCase() }}</el-tag>
                </template>
              </el-table-column>
              <el-table-column label="协商速率" width="105">
                <template #default="{ row }"><span class="mono">{{ row.speed_mbps ? `${row.speed_mbps} Mbps` : '-' }}</span></template>
              </el-table-column>
              <el-table-column label="计数器" width="76">
                <template #default="{ row }"><span class="mono">{{ row.is_64bit ? '64-bit' : '32-bit' }}</span></template>
              </el-table-column>
              <el-table-column label="下行 / 上行速率" width="165">
                <template #default="{ row }"><span class="mono">↓ {{ row.rx_mbps.toFixed(2) }} / ↑ {{ row.tx_mbps.toFixed(2) }} Mbps</span></template>
              </el-table-column>
              <el-table-column label="错误包 (In/Out)" width="125">
                <template #default="{ row }"><span class="mono">{{ row.in_errors }} / {{ row.out_errors }}</span></template>
              </el-table-column>
              <el-table-column label="丢弃包 (In/Out)" width="125">
                <template #default="{ row }"><span class="mono">{{ row.in_discards }} / {{ row.out_discards }}</span></template>
              </el-table-column>
              <el-table-column prop="counter_event" label="事件标注" width="120">
                <template #default="{ row }"><span class="mono">{{ row.counter_event || '-' }}</span></template>
              </el-table-column>
            </el-table>
          </div>
        </template>
      </template>

      <el-empty v-else description="当前未配置 SNMP 设备。HomeNet Monitor 可在无 SNMP 环境下独立运行；点击右上角「新增 SNMP 设备」可接入家用路由器、OpenWrt 或 iStoreOS。" :image-size="60" />
    </section>

    <!-- SNMP Device Modal -->
    <el-dialog v-model="devDialog" :title="devForm.id ? '编辑 SNMP 设备' : '新增 SNMP 设备'" width="580px">
      <el-form :model="devForm" label-width="125px" size="small">
        <el-form-item label="设备名称" required>
          <el-input v-model="devForm.name" placeholder="例如：主路由 OpenWrt" />
        </el-form-item>
        <el-row :gutter="12">
          <el-col :span="15">
            <el-form-item label="设备 IP / 主机" required>
              <el-input v-model="devForm.host" placeholder="例如 192.168.50.1" />
            </el-form-item>
          </el-col>
          <el-col :span="9">
            <el-form-item label="端口">
              <el-input-number v-model="devForm.port" :min="1" :max="65535" />
            </el-form-item>
          </el-col>
        </el-row>
        <el-form-item label="设备适配类型">
          <el-select v-model="devForm.device_type" style="width: 100%">
            <el-option label="OpenWrt / iStoreOS 软路由（自动适配 UCD-SNMP 与 pppoe-wan）" value="openwrt" />
            <el-option label="通用家庭路由器" value="router" />
            <el-option label="网管交换机" value="switch" />
            <el-option label="通用标准 MIB 设备" value="generic" />
          </el-select>
        </el-form-item>
        <el-form-item label="SNMP 版本">
          <el-radio-group v-model="devForm.version">
            <el-radio-button value="v2c">SNMP v2c（只读）</el-radio-button>
            <el-radio-button value="v3">SNMP v3（USM 加密）</el-radio-button>
          </el-radio-group>
        </el-form-item>

        <el-form-item v-if="devForm.version === 'v2c'" label="只读 Community">
          <el-input v-model="devForm.community" show-password placeholder="默认 public（AES-256-GCM 加密存储）" />
        </el-form-item>

        <template v-if="devForm.version === 'v3'">
          <el-form-item label="v3 用户名"><el-input v-model="devForm.v3_username" /></el-form-item>
          <el-form-item label="安全级别">
            <el-select v-model="devForm.v3_security" style="width: 100%">
              <el-option label="authPriv（认证+加密，推荐）" value="authPriv" />
              <el-option label="authNoPriv（仅认证）" value="authNoPriv" />
              <el-option label="noAuthNoPriv" value="noAuthNoPriv" />
            </el-select>
          </el-form-item>
          <el-row v-if="devForm.v3_security !== 'noAuthNoPriv'" :gutter="12">
            <el-col :span="10">
              <el-form-item label="认证算法">
                <el-select v-model="devForm.v3_auth_proto"><el-option label="SHA" value="SHA" /><el-option label="SHA256" value="SHA256" /><el-option label="MD5" value="MD5" /></el-select>
              </el-form-item>
            </el-col>
            <el-col :span="14">
              <el-form-item label="认证密码"><el-input v-model="devForm.v3_auth_pass" show-password /></el-form-item>
            </el-col>
          </el-row>
          <el-row v-if="devForm.v3_security === 'authPriv'" :gutter="12">
            <el-col :span="10">
              <el-form-item label="加密算法">
                <el-select v-model="devForm.v3_priv_proto"><el-option label="AES" value="AES" /><el-option label="AES256" value="AES256" /><el-option label="DES" value="DES" /></el-select>
              </el-form-item>
            </el-col>
            <el-col :span="14">
              <el-form-item label="加密密钥"><el-input v-model="devForm.v3_priv_pass" show-password /></el-form-item>
            </el-col>
          </el-row>
        </template>

        <el-row :gutter="12">
          <el-col :span="12">
            <el-form-item label="指定 WAN 接口">
              <el-input v-model="devForm.wan_interface" placeholder="可选，如 pppoe-wan" />
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="采集周期 (秒)">
              <el-input-number v-model="devForm.poll_interval_sec" :min="10" :max="300" />
            </el-form-item>
          </el-col>
        </el-row>
        <el-form-item label="启用采集"><el-switch v-model="devForm.enabled" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="devDialog = false">取消</el-button>
        <el-button type="primary" @click="saveDevice">保存设备</el-button>
      </template>
    </el-dialog>

    <!-- Public IP Config Dialog -->
    <el-dialog v-model="pubCfgVisible" title="公网 IP 外部查询服务与 CGNAT 对照配置" width="560px">
      <el-alert
        type="info"
        :closable="false"
        show-icon
        style="margin-bottom: 14px"
        title="开启后将定期向下方明确列出的外部服务发起纯 GET 请求获取出口公网 IP；可随时关闭。"
      />
      <el-form :model="pubForm" label-width="135px" size="small">
        <el-form-item label="启用公网 IP 监测"><el-switch v-model="pubForm.enabled" /></el-form-item>
        <el-form-item label="检测间隔 (分钟)"><el-input-number v-model="pubForm.interval_min" :min="5" :max="1440" /></el-form-item>
        <el-form-item label="IPv4 查询服务">
          <el-input v-model="v4EndpointsText" type="textarea" :rows="2" placeholder="每行一个 URL，如 https://4.ipw.cn" />
        </el-form-item>
        <el-form-item label="IPv6 查询服务">
          <el-input v-model="v6EndpointsText" type="textarea" :rows="2" placeholder="每行一个 URL，如 https://6.ipw.cn" />
        </el-form-item>
        <el-form-item label="手动 WAN IP (可选)">
          <el-input v-model="pubForm.manual_wan_ip" placeholder="若未配 SNMP，可填路由器 WAN 口 IP 用于 CGNAT 对照" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="pubCfgVisible = false">取消</el-button>
        <el-button type="primary" @click="savePublicIPConfig">保存配置</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
import type { EChartsOption } from 'echarts'
import { api, ApiError, formatDuration, formatTime } from '@/api/client'
import { useAppStore } from '@/stores/app'
import EChartBox from '@/components/EChartBox.vue'

const app = useAppStore()

// Public IP state
const pubStatus = ref<any>(null)
const checkingIP = ref(false)
const pubCfgVisible = ref(false)
const pubForm = reactive<any>({ enabled: true, interval_min: 15, ipv4_endpoints: [], ipv6_endpoints: [], manual_wan_ip: '' })
const v4EndpointsText = ref('')
const v6EndpointsText = ref('')

const pubLatest = computed(() => pubStatus.value?.latest || null)
const pubHistory = computed(() => pubStatus.value?.history || [])

// SNMP state
const devices = ref<any[]>([])
const selectedDevId = ref<number | null>(null)
const wanSeries = ref<any[]>([])
const devDialog = ref(false)
const devForm = reactive<any>({
  id: 0, name: '', host: '', port: 161, device_type: 'openwrt', version: 'v2c',
  community: 'public', v3_username: '', v3_security: 'authPriv', v3_auth_proto: 'SHA',
  v3_auth_pass: '', v3_priv_proto: 'AES', v3_priv_pass: '', poll_interval_sec: 15,
  wan_interface: '', enabled: true,
})

const activeDevice = computed(() => devices.value.find((d) => d.id === selectedDevId.value) || devices.value[0] || null)

const cgnatColor = computed(() => {
  const s = pubLatest.value?.cgnat_status
  if (s === 'public_direct') return 'var(--hn-ok)'
  if (s === 'suspected_cgnat' || s === 'double_nat_or_cgnat') return 'var(--hn-warn)'
  return 'var(--hn-text-dim)'
})

const cgnatAccent = computed(() => {
  const s = pubLatest.value?.cgnat_status
  if (s === 'public_direct') return 'accent-ok'
  if (s === 'suspected_cgnat' || s === 'double_nat_or_cgnat') return 'accent-warn'
  return 'accent-dim'
})

function cgnatLabel(s?: string) {
  if (s === 'public_direct') return '公网直连 IPv4'
  if (s === 'suspected_cgnat') return '疑似 CGNAT'
  if (s === 'double_nat_or_cgnat') return '二级 NAT / CGNAT'
  return '无法确认'
}

function cgnatTagType(s?: string) {
  if (s === 'public_direct') return 'success'
  if (s === 'suspected_cgnat' || s === 'double_nat_or_cgnat') return 'warning'
  return 'info'
}

const wanChartOption = computed<EChartsOption>(() => {
  const isDark = app.dark
  const textColor = isDark ? '#95a7be' : '#475569'
  const gridColor = isDark ? 'rgba(148,168,198,0.13)' : 'rgba(100,116,139,0.2)'
  const primary = isDark ? '#22d3ee' : '#0891b2'
  return {
    animation: false,
    grid: { top: 40, left: 50, right: 16, bottom: 26 },
    legend: { top: 0, left: 'center', textStyle: { color: textColor, fontSize: 12 } },
    tooltip: {
      trigger: 'axis',
      backgroundColor: isDark ? '#141c2a' : '#ffffff',
      borderColor: isDark ? '#2c3c54' : '#cbd5e1',
      textStyle: { color: isDark ? '#eef3f9' : '#0c1421', fontSize: 12.5 },
    },
    xAxis: { type: 'time', axisLabel: { color: textColor, fontSize: 11 }, axisLine: { lineStyle: { color: gridColor } } },
    yAxis: { type: 'value', name: 'Mbps', nameTextStyle: { color: textColor }, axisLabel: { color: textColor, fontSize: 11 }, splitLine: { lineStyle: { color: gridColor } } },
    series: [
      { name: 'WAN 下行 (Rx)', type: 'line', showSymbol: false, lineStyle: { width: 2, color: primary }, itemStyle: { color: primary }, areaStyle: { color: isDark ? 'rgba(34,211,238,0.12)' : 'rgba(8,145,178,0.12)' }, data: wanSeries.value.map((x) => [x.ts, x.rx_mbps]) },
      { name: 'WAN 上行 (Tx)', type: 'line', showSymbol: false, lineStyle: { width: 1.8, color: '#10b981' }, itemStyle: { color: '#10b981' }, data: wanSeries.value.map((x) => [x.ts, x.tx_mbps]) },
    ],
  }
})

async function loadPublicIP() {
  const res = await api.get<any>('/api/v1/publicip/status')
  pubStatus.value = res
  Object.assign(pubForm, res.config || {})
  v4EndpointsText.value = (pubForm.ipv4_endpoints || []).join('\n')
  v6EndpointsText.value = (pubForm.ipv6_endpoints || []).join('\n')
}

async function checkPublicIP() {
  checkingIP.value = true
  try {
    const rec = await api.post<any>('/api/v1/publicip/check')
    ElMessage.success(`公网 IP 检测完成：IPv4 ${rec.ipv4 || '无'} / IPv6 ${rec.ipv6 || '无'}`)
    await loadPublicIP()
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '检测失败')
  } finally {
    checkingIP.value = false
  }
}

async function savePublicIPConfig() {
  try {
    pubForm.ipv4_endpoints = v4EndpointsText.value.split('\n').map((s) => s.trim()).filter(Boolean)
    pubForm.ipv6_endpoints = v6EndpointsText.value.split('\n').map((s) => s.trim()).filter(Boolean)
    await api.put('/api/v1/publicip/config', pubForm)
    ElMessage.success('公网 IP 查询配置已保存')
    pubCfgVisible.value = false
    await loadPublicIP()
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '保存失败')
  }
}

async function loadDevices() {
  const res = await api.get<{ devices: any[] }>('/api/v1/snmp/devices')
  devices.value = res.devices || []
  if (!selectedDevId.value && devices.value.length > 0) {
    selectedDevId.value = devices.value[0].id
  }
  await loadSNMPMetrics()
}

async function loadSNMPMetrics() {
  if (!selectedDevId.value) {
    wanSeries.value = []
    return
  }
  const res = await api.get<any>(`/api/v1/snmp/metrics?device_id=${selectedDevId.value}&role=wan&${app.rangeQuery}`)
  wanSeries.value = res.interfaces || []
}

function onSelectDevice(row: any) {
  selectedDevId.value = row.id
  loadSNMPMetrics()
}

function openNewDevice() {
  Object.assign(devForm, {
    id: 0, name: '', host: '', port: 161, device_type: 'openwrt', version: 'v2c',
    community: 'public', v3_username: '', v3_security: 'authPriv', v3_auth_proto: 'SHA',
    v3_auth_pass: '', v3_priv_proto: 'AES', v3_priv_pass: '', poll_interval_sec: 15,
    wan_interface: '', enabled: true,
  })
  devDialog.value = true
}

function editDevice(row: any) {
  Object.assign(devForm, row)
  devDialog.value = true
}

async function saveDevice() {
  try {
    if (devForm.id > 0) {
      await api.put(`/api/v1/snmp/devices/${devForm.id}`, devForm)
    } else {
      await api.post('/api/v1/snmp/devices', devForm)
    }
    ElMessage.success('SNMP 设备配置已加密保存')
    devDialog.value = false
    await loadDevices()
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '保存失败')
  }
}

async function deleteDevice(id: number) {
  try {
    await api.del(`/api/v1/snmp/devices/${id}`)
    ElMessage.success('已删除 SNMP 设备')
    selectedDevId.value = null
    await loadDevices()
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '删除失败')
  }
}

async function testDevice(row: any) {
  try {
    const res = await api.post<any>(`/api/v1/snmp/devices/${row.id}/test`)
    ElMessage.success(`采集成功：识别到 ${res.interfaces?.length || 0} 个接口`)
    await loadDevices()
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : 'SNMP 采集测试失败')
  }
}

onMounted(() => {
  loadPublicIP()
  loadDevices()
})
watch(() => app.rangeQuery, loadSNMPMetrics)
</script>
