<template>
  <div class="login-page">
    <div class="login-card panel">
      <div class="login-head">
        <div class="login-logo" aria-hidden="true">
          <svg viewBox="0 0 28 28" width="24" height="24" fill="none">
            <path
              d="M3 15.5h4.5l2.8-7.5 3.8 11.5 3.1-7 2 3H25"
              stroke="currentColor"
              stroke-width="2.1"
              stroke-linecap="round"
              stroke-linejoin="round"
            />
          </svg>
        </div>
        <div>
          <h1 class="login-title">HomeNet Monitor</h1>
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

        <el-alert v-if="errorMsg" :title="errorMsg" type="error" :closable="false" style="margin-bottom: 14px" />

        <el-button type="primary" native-type="submit" :loading="loading" style="width: 100%; height: 38px">
          {{ app.initialized ? '登录监控平台' : '完成初始化并进入平台' }}
        </el-button>
      </el-form>

      <div v-if="app.initialized" class="login-public-link">
        <router-link to="/overview">← 返回网络总览（公开只读视图）</router-link>
      </div>

      <div class="login-foot">
        <span>本地自治监听 · SQLite WAL 持久化</span>
        <span class="mono">{{ app.version }}</span>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api, ApiError } from '@/api/client'
import { useAppStore } from '@/stores/app'

const route = useRoute()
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
    const rawRedirect = typeof route.query.redirect === 'string' ? route.query.redirect : ''
    const safeTarget = rawRedirect.startsWith('/') && !rawRedirect.startsWith('//') ? rawRedirect : '/overview'
    router.replace(safeTarget)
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
  min-height: 100dvh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 20px;
  background-color: var(--hn-bg);
  background-image:
    linear-gradient(to right, var(--hn-divider) 1px, transparent 1px),
    linear-gradient(to bottom, var(--hn-divider) 1px, transparent 1px);
  background-size: 36px 36px;
}

.login-card {
  width: 100%;
  max-width: 428px;
  padding: 28px 26px 22px;
  border-color: var(--hn-border-strong);
  box-shadow: 0 20px 48px rgba(0, 0, 0, 0.28);
}

.login-head {
  display: flex;
  align-items: center;
  gap: 13px;
  margin-bottom: 22px;
  padding-bottom: 16px;
  border-bottom: 1px solid var(--hn-divider);
}

.login-logo {
  width: 42px;
  height: 42px;
  border-radius: 9px;
  background: var(--hn-accent-soft);
  border: 1px solid var(--hn-accent-border);
  color: var(--hn-accent);
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.login-title {
  margin: 0;
  font-size: 19px;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: var(--hn-text);
}

.login-sub {
  font-size: 13px;
  color: var(--hn-text-dim);
  margin-top: 2px;
}

.gw-tip {
  font-size: 13px;
  padding: 9px 12px;
  margin-bottom: 14px;
  border-radius: 6px;
  background: var(--hn-surface-alt);
  border: 1px solid var(--hn-border);
  color: var(--hn-text-muted);
}

.login-public-link {
  margin-top: 14px;
  text-align: center;
  font-size: 13px;
}

.login-public-link a {
  color: var(--hn-accent);
  text-decoration: none;
  font-weight: 500;
}

.login-public-link a:hover {
  text-decoration: underline;
}

.login-foot {
  margin-top: 18px;
  padding-top: 14px;
  border-top: 1px solid var(--hn-divider);
  display: flex;
  justify-content: space-between;
  font-size: 12.5px;
  color: var(--hn-text-dim);
}
</style>
