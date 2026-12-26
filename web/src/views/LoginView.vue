<template>
  <div class="login-page">
    <div class="login-card panel">
      <div class="login-head">
        <div class="login-logo">HN</div>
        <div>
          <h2 class="login-title">HomeNet Monitor</h2>
          <div class="login-sub">家庭宽带网络质量监测平台 · 本地自治探针</div>
        </div>
      </div>

      <el-alert
        v-if="!app.initialized"
        type="info"
        :closable="false"
        show-icon
        style="margin-bottom: 14px"
        title="首次运行初始化：请设置本地管理员密码（至少 8 位）"
      />

      <div v-if="!app.initialized && app.detectedGateway" class="gw-tip">
        已自动识别本机默认网关：<span class="mono">{{ app.detectedGateway }}</span>
        <span v-if="app.detectedInterface">（出口网卡 {{ app.detectedInterface }}）</span>
      </div>

      <el-form :model="form" label-position="top" @submit.prevent="onSubmit">
        <el-form-item label="管理员用户名">
          <el-input v-model="form.username" placeholder="admin" autocomplete="username" />
        </el-form-item>

        <el-form-item label="密码">
          <el-input
            v-model="form.password"
            type="password"
            show-password
            :placeholder="app.initialized ? '请输入管理员密码' : '请设置至少 8 位强密码'"
            autocomplete="current-password"
          />
        </el-form-item>

        <el-form-item v-if="!app.initialized" label="确认密码">
          <el-input
            v-model="form.confirmPassword"
            type="password"
            show-password
            placeholder="请再次输入密码"
          />
        </el-form-item>

        <el-form-item v-if="!app.initialized">
          <el-checkbox v-model="form.applyDefault">
            自动导入推荐默认探测目标模板（含默认网关、国内/国际 DNS、主流网站 TCP/HTTP）
          </el-checkbox>
        </el-form-item>

        <el-alert v-if="errorMsg" :title="errorMsg" type="error" :closable="false" style="margin-bottom: 12px" />

        <el-button type="primary" native-type="submit" :loading="loading" style="width: 100%">
          {{ app.initialized ? '登录监控平台' : '完成初始化并进入平台' }}
        </el-button>
      </el-form>

      <div class="login-foot">
        <span>默认本地监听 · 数据持久化于本地 SQLite WAL</span>
        <span class="mono">{{ app.version }}</span>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, ApiError } from '@/api/client'
import { useAppStore } from '@/stores/app'

const router = useRouter()
const app = useAppStore()
const loading = ref(false)
const errorMsg = ref('')

const form = reactive({
  username: 'admin',
  password: '',
  confirmPassword: '',
  applyDefault: true,
})

onMounted(async () => {
  await app.checkAuth().catch(() => {})
  if (app.authenticated) {
    router.replace('/overview')
  }
})

async function onSubmit() {
  errorMsg.value = ''
  if (!form.password) {
    errorMsg.value = '请输入密码'
    return
  }
  if (!app.initialized) {
    if (form.password.length < 8) {
      errorMsg.value = '管理员密码长度至少需要 8 位'
      return
    }
    if (form.password !== form.confirmPassword) {
      errorMsg.value = '两次输入的密码不一致'
      return
    }
  }

  loading.value = true
  try {
    if (!app.initialized) {
      await api.post('/api/v1/auth/setup', {
        username: form.username.trim() || 'admin',
        password: form.password,
        apply_default_targets: form.applyDefault,
      })
    } else {
      await api.post('/api/v1/auth/login', {
        username: form.username.trim() || 'admin',
        password: form.password,
      })
    }
    await app.checkAuth()
    router.replace('/overview')
  } catch (e: unknown) {
    errorMsg.value = e instanceof ApiError ? e.message : '请求失败，请检查服务是否正常运行'
  } finally {
    loading.value = false
  }
}
</script>

<style scoped>
.login-page {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 20px;
  background: var(--hn-bg);
}
.login-card {
  width: 100%;
  max-width: 420px;
  padding: 24px;
}
.login-head {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 18px;
}
.login-logo {
  width: 40px;
  height: 40px;
  border-radius: 8px;
  background: var(--hn-accent);
  color: #fff;
  font-weight: 800;
  font-size: 16px;
  display: flex;
  align-items: center;
  justify-content: center;
}
.login-title {
  margin: 0;
  font-size: 18px;
  font-weight: 700;
}
.login-sub {
  font-size: 12px;
  color: var(--hn-text-dim);
}
.gw-tip {
  font-size: 12px;
  padding: 8px 10px;
  margin-bottom: 12px;
  border-radius: 5px;
  background: var(--hn-surface-alt);
  border: 1px solid var(--hn-border);
  color: var(--hn-text-muted);
}
.login-foot {
  margin-top: 16px;
  padding-top: 12px;
  border-top: 1px solid var(--hn-border);
  display: flex;
  justify-content: space-between;
  font-size: 11px;
  color: var(--hn-text-dim);
}
</style>
