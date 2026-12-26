<template>
  <div class="stack-12">
    <div class="panel">
      <el-tabs v-model="activeTab">
        <!-- Tab 1: Alert Deliveries & Offline Replay Queue -->
        <el-tab-pane label="告警历史与断网补发队列" name="deliveries">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; flex-wrap: wrap; gap: 8px">
            <el-radio-group v-model="delivStatus" size="small" @change="loadDeliveries">
              <el-radio-button value="all">全部</el-radio-button>
              <el-radio-button value="sent">已送达</el-radio-button>
              <el-radio-button value="pending_retry">断网暂存待补发</el-radio-button>
              <el-radio-button value="suppressed">已抑制</el-radio-button>
              <el-radio-button value="failed">失败</el-radio-button>
            </el-radio-group>
            <div style="display: flex; gap: 8px">
              <el-button size="small" type="warning" :loading="replaying" @click="replayNow">立即补发暂存队列</el-button>
              <el-button size="small" @click="loadDeliveries">刷新</el-button>
            </div>
          </div>

          <el-table :data="deliveries" size="small" stripe max-height="460">
            <el-table-column label="触发时间" width="152">
              <template #default="{ row }"><span class="mono">{{ formatTime(row.triggered_at) }}</span></template>
            </el-table-column>
            <el-table-column prop="channel_name" label="通知渠道" width="125" />
            <el-table-column label="状态" width="115">
              <template #default="{ row }">
                <el-tag :type="delivTag(row.status)" size="small">
                  {{ delivLabel(row.status) }}{{ row.is_replayed ? ' (补发)' : '' }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="title" label="标题" min-width="200" show-overflow-tooltip />
            <el-table-column prop="last_error" label="备注 / 错误" min-width="180" show-overflow-tooltip />
          </el-table>
        </el-tab-pane>

        <!-- Tab 2: Notification Channels -->
        <el-tab-pane label="通知渠道管理" name="channels">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px">
            <span class="panel-subtitle">支持 Telegram / 企业微信 / Server酱 / Bark / Email / Webhook；所有密钥均经 AES-256-GCM 加密落盘</span>
            <el-button size="small" type="primary" @click="openNewChannel">新增通知渠道</el-button>
          </div>
          <el-table :data="channels" size="small" stripe>
            <el-table-column prop="name" label="渠道名称" min-width="150" />
            <el-table-column prop="channel_type" label="类型" width="110">
              <template #default="{ row }"><el-tag size="small">{{ channelLabel(row.channel_type) }}</el-tag></template>
            </el-table-column>
            <el-table-column label="启用" width="80">
              <template #default="{ row }"><el-tag :type="row.enabled ? 'success' : 'info'" size="small">{{ row.enabled ? '启用' : '停用' }}</el-tag></template>
            </el-table-column>
            <el-table-column label="操作" width="210">
              <template #default="{ row }">
                <el-button link size="small" type="primary" @click="testChannel(row)">发送测试</el-button>
                <el-button link size="small" @click="editChannel(row)">编辑</el-button>
                <el-popconfirm title="确定删除该通知渠道吗？" @confirm="deleteChannel(row.id)">
                  <template #reference>
                    <el-button link size="small" type="danger">删除</el-button>
                  </template>
                </el-popconfirm>
              </template>
            </el-table-column>
          </el-table>
        </el-tab-pane>

        <!-- Tab 3: Alert Rules -->
        <el-tab-pane label="告警规则与维护窗口" name="rules">
          <el-table :data="rules" size="small" stripe>
            <el-table-column prop="name" label="规则名称" min-width="180" />
            <el-table-column prop="description" label="触发说明" min-width="220" show-overflow-tooltip />
            <el-table-column label="阈值" width="95">
              <template #default="{ row }">
                <el-input-number v-model="row.threshold_value" size="small" :controls="false" style="width: 72px" />
              </template>
            </el-table-column>
            <el-table-column label="冷却(秒)" width="96">
              <template #default="{ row }">
                <el-input-number v-model="row.cooldown_sec" :min="0" :max="86400" size="small" :controls="false" style="width: 72px" />
              </template>
            </el-table-column>
            <el-table-column label="维护窗口 (HH:MM)" width="170">
              <template #default="{ row }">
                <div style="display: flex; gap: 4px; align-items: center">
                  <el-input v-model="row.maint_window_start" size="small" placeholder="03:00" style="width: 66px" />
                  <span>-</span>
                  <el-input v-model="row.maint_window_end" size="small" placeholder="04:00" style="width: 66px" />
                </div>
              </template>
            </el-table-column>
            <el-table-column label="恢复通知" width="76">
              <template #default="{ row }"><el-switch v-model="row.notify_on_recovery" size="small" /></template>
            </el-table-column>
            <el-table-column label="启用" width="66">
              <template #default="{ row }"><el-switch v-model="row.enabled" size="small" /></template>
            </el-table-column>
            <el-table-column label="操作" width="140">
              <template #default="{ row }">
                <el-button link size="small" type="primary" @click="saveRule(row)">保存</el-button>
                <el-button link size="small" type="warning" @click="silenceRule(row, 3600)">静默1h</el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-tab-pane>

        <!-- Tab 4: External Heartbeat -->
        <el-tab-pane label="外部心跳监测（离网盲区补充）" name="heartbeat">
          <el-alert
            type="info"
            :closable="false"
            show-icon
            style="margin-bottom: 12px"
            title="当家庭宽带彻底断网时，本地探针无法外发消息；配置外部心跳（如 Healthchecks.io / Uptime Kuma Push URL）后，外部服务可在失联超时后向你推送断网告警。"
          />
          <el-form :model="hb" label-width="130px" size="small" style="max-width: 560px">
            <el-form-item label="启用外部心跳">
              <el-switch v-model="hb.enabled" />
            </el-form-item>
            <el-form-item label="心跳推送 URL">
              <el-input v-model="hb.url" placeholder="https://hc-ping.com/<uuid> 或 Uptime Kuma Push URL" />
            </el-form-item>
            <el-form-item label="心跳间隔 (秒)">
              <el-input-number v-model="hb.interval_sec" :min="15" :max="3600" />
            </el-form-item>
            <el-form-item label="最近推送状态">
              <span class="mono">{{ hb.last_status || '尚未发送' }} ({{ formatTime(hb.last_sent_at) }})</span>
            </el-form-item>
            <el-form-item>
              <el-button type="primary" @click="saveHeartbeat">保存外部心跳配置</el-button>
            </el-form-item>
          </el-form>
        </el-tab-pane>
      </el-tabs>
    </div>

    <!-- Channel Modal -->
    <el-dialog v-model="chDialog" :title="chForm.id ? '编辑通知渠道' : '新增通知渠道'" width="540px">
      <el-form :model="chForm" label-width="110px" size="small">
        <el-form-item label="渠道名称" required>
          <el-input v-model="chForm.name" placeholder="例如：家庭运维 Telegram" />
        </el-form-item>
        <el-form-item label="渠道类型">
          <el-select v-model="chForm.channel_type" style="width: 100%">
            <el-option label="Telegram Bot" value="telegram" />
            <el-option label="企业微信机器人" value="wecom" />
            <el-option label="Server酱 (Turbo)" value="serverchan" />
            <el-option label="Bark (iOS)" value="bark" />
            <el-option label="Email (SMTP)" value="email" />
            <el-option label="自定义 Webhook" value="webhook" />
          </el-select>
        </el-form-item>

        <template v-if="chForm.channel_type === 'telegram'">
          <el-form-item label="Bot Token"><el-input v-model="chForm.config.bot_token" show-password placeholder="123456:ABC..." /></el-form-item>
          <el-form-item label="Chat ID"><el-input v-model="chForm.config.chat_id" placeholder="-100123456789" /></el-form-item>
          <el-form-item label="API Base (可选)"><el-input v-model="chForm.config.api_base" placeholder="默认 https://api.telegram.org" /></el-form-item>
        </template>

        <template v-if="chForm.channel_type === 'wecom'">
          <el-form-item label="Webhook URL"><el-input v-model="chForm.config.webhook_url" show-password placeholder="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=..." /></el-form-item>
        </template>

        <template v-if="chForm.channel_type === 'serverchan'">
          <el-form-item label="SendKey"><el-input v-model="chForm.config.send_key" show-password placeholder="SCT..." /></el-form-item>
        </template>

        <template v-if="chForm.channel_type === 'bark'">
          <el-form-item label="Server URL"><el-input v-model="chForm.config.server_url" placeholder="默认 https://api.day.app" /></el-form-item>
          <el-form-item label="Device Key"><el-input v-model="chForm.config.device_key" show-password placeholder="Bark 设备 Key" /></el-form-item>
        </template>

        <template v-if="chForm.channel_type === 'email'">
          <el-form-item label="SMTP Host"><el-input v-model="chForm.config.smtp_host" placeholder="smtp.qq.com" /></el-form-item>
          <el-form-item label="SMTP Port"><el-input v-model="chForm.config.smtp_port" placeholder="465 或 587" /></el-form-item>
          <el-form-item label="用户名"><el-input v-model="chForm.config.username" /></el-form-item>
          <el-form-item label="密码 / 授权码"><el-input v-model="chForm.config.password" show-password /></el-form-item>
          <el-form-item label="发件人 From"><el-input v-model="chForm.config.from" /></el-form-item>
          <el-form-item label="收件人 To"><el-input v-model="chForm.config.to" placeholder="多个用逗号分隔" /></el-form-item>
        </template>

        <template v-if="chForm.channel_type === 'webhook'">
          <el-form-item label="Webhook URL"><el-input v-model="chForm.config.url" placeholder="https://..." /></el-form-item>
          <el-form-item label="HMAC Secret"><el-input v-model="chForm.config.secret" show-password placeholder="可选，用于 X-HomeNet-Signature 签名" /></el-form-item>
        </template>

        <el-form-item label="启用">
          <el-switch v-model="chForm.enabled" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="chDialog = false">取消</el-button>
        <el-button type="primary" @click="saveChannel">保存渠道</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { api, ApiError, formatTime } from '@/api/client'

const activeTab = ref('deliveries')
const delivStatus = ref('all')
const deliveries = ref<any[]>([])
const channels = ref<any[]>([])
const rules = ref<any[]>([])
const replaying = ref(false)
const chDialog = ref(false)

const hb = reactive({
  enabled: false,
  url: '',
  interval_sec: 60,
  last_sent_at: 0,
  last_status: '',
})

const chForm = reactive<any>({
  id: 0,
  name: '',
  channel_type: 'webhook',
  enabled: true,
  config: {},
})

function channelLabel(t: string) {
  const m: Record<string, string> = {
    telegram: 'Telegram', wecom: '企业微信', serverchan: 'Server酱', bark: 'Bark', email: 'Email', webhook: 'Webhook',
  }
  return m[t] || t
}

function delivLabel(s: string) {
  if (s === 'sent') return '已送达'
  if (s === 'pending_retry') return '待补发'
  if (s === 'suppressed') return '已抑制'
  return '失败'
}

function delivTag(s: string) {
  if (s === 'sent') return 'success'
  if (s === 'pending_retry') return 'warning'
  if (s === 'suppressed') return 'info'
  return 'danger'
}

async function loadDeliveries() {
  const res = await api.get<{ deliveries: any[] }>(`/api/v1/alerts/deliveries?status=${delivStatus.value}&limit=100`)
  deliveries.value = res.deliveries || []
}

async function loadAll() {
  const [chRes, rRes, hbRes] = await Promise.all([
    api.get<{ channels: any[] }>('/api/v1/alerts/channels'),
    api.get<{ rules: any[] }>('/api/v1/alerts/rules'),
    api.get<any>('/api/v1/alerts/heartbeat'),
  ])
  channels.value = chRes.channels || []
  rules.value = rRes.rules || []
  Object.assign(hb, hbRes || {})
  await loadDeliveries()
}

function openNewChannel() {
  chForm.id = 0
  chForm.name = ''
  chForm.channel_type = 'webhook'
  chForm.enabled = true
  chForm.config = {}
  chDialog.value = true
}

function editChannel(row: any) {
  chForm.id = row.id
  chForm.name = row.name
  chForm.channel_type = row.channel_type
  chForm.enabled = row.enabled
  chForm.config = { ...(row.config || {}) }
  chDialog.value = true
}

async function saveChannel() {
  try {
    if (chForm.id > 0) {
      await api.put(`/api/v1/alerts/channels/${chForm.id}`, chForm)
    } else {
      await api.post('/api/v1/alerts/channels', chForm)
    }
    ElMessage.success('通知渠道已加密保存')
    chDialog.value = false
    await loadAll()
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '保存失败')
  }
}

async function deleteChannel(id: number) {
  try {
    await api.del(`/api/v1/alerts/channels/${id}`)
    ElMessage.success('渠道已删除')
    await loadAll()
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '删除失败')
  }
}

async function testChannel(row: any) {
  try {
    await api.post(`/api/v1/alerts/channels/${row.id}/test`)
    ElMessage.success(`测试消息已成功发送至 ${row.name}`)
    await loadDeliveries()
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '发送测试失败')
  }
}

async function saveRule(row: any) {
  try {
    await api.put(`/api/v1/alerts/rules/${row.rule_key}`, row)
    ElMessage.success(`规则「${row.name}」已更新`)
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '保存规则失败')
  }
}

async function silenceRule(row: any, sec: number) {
  row.silenced_until = Date.now() + sec * 1000
  await saveRule(row)
}

async function replayNow() {
  replaying.value = true
  try {
    const res = await api.post<{ replayed: number }>('/api/v1/alerts/replay')
    ElMessage.success(`补发任务执行完毕：成功补发 ${res.replayed} 条`)
    await loadDeliveries()
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '补发失败')
  } finally {
    replaying.value = false
  }
}

async function saveHeartbeat() {
  try {
    const res = await api.put<any>('/api/v1/alerts/heartbeat', hb)
    Object.assign(hb, res || {})
    ElMessage.success('外部心跳配置已保存')
  } catch (e: unknown) {
    ElMessage.error(e instanceof ApiError ? e.message : '保存失败')
  }
}

onMounted(loadAll)
</script>
