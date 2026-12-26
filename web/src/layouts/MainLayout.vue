<template>
  <div class="hn-shell">
    <!-- Mobile drawer backdrop -->
    <div v-if="mobileOpen" class="hn-backdrop" aria-hidden="true" @click="mobileOpen = false" />

    <aside class="hn-sidebar" :class="{ open: mobileOpen }" aria-label="主导航">
      <router-link to="/overview" class="hn-brand" @click="mobileOpen = false">
        <div class="hn-logo" aria-hidden="true">
          <svg viewBox="0 0 28 28" width="22" height="22" fill="none">
            <path
              d="M3 15.5h4.5l2.8-7.5 3.8 11.5 3.1-7 2 3H25"
              stroke="currentColor"
              stroke-width="2.1"
              stroke-linecap="round"
              stroke-linejoin="round"
            />
          </svg>
        </div>
        <div class="hn-brand-copy">
          <div class="hn-brand-title">HomeNet Monitor</div>
          <div class="hn-brand-sub mono">{{ app.version }}</div>
        </div>
      </router-link>

      <nav class="hn-nav">
        <div v-for="group in navGroups" :key="group.title" class="hn-nav-group">
          <div class="hn-nav-group-label">{{ group.title }}</div>
          <router-link
            v-for="item in group.items"
            :key="item.path"
            :to="item.path"
            class="hn-nav-item"
            active-class="active"
            @click="mobileOpen = false"
          >
            <el-icon class="hn-nav-icon"><component :is="item.icon" /></el-icon>
            <span class="hn-nav-label">{{ item.label }}</span>
            <span v-if="item.badge" class="hn-nav-badge">{{ item.badge }}</span>
          </router-link>
        </div>
      </nav>

      <div class="hn-sidebar-foot">
        <template v-if="app.authenticated">
          <div class="hn-live-row">
            <span class="status-dot" :class="app.sseConnected ? 'healthy' : 'pending'" />
            <span class="hn-live-text">{{ app.sseConnected ? '实时数据流已连接' : '轮询重连中' }}</span>
          </div>
          <div class="hn-user-row">
            <span class="hn-user-name mono">{{ app.username || 'admin' }}</span>
            <el-button link size="small" class="hn-logout-btn" @click="onLogout">退出</el-button>
          </div>
        </template>
        <template v-else>
          <div class="hn-live-row">
            <span class="status-dot healthy" />
            <span class="hn-live-text">公开只读总览</span>
          </div>
          <el-button type="primary" size="small" style="width: 100%" @click="goLogin">管理员登录</el-button>
        </template>
      </div>
    </aside>

    <div class="hn-main">
      <header class="hn-topbar" :class="{ scrolled: isScrolled }">
        <div class="hn-topbar-left">
          <button
            type="button"
            class="hn-icon-btn hn-menu-btn"
            aria-label="打开导航菜单"
            @click="mobileOpen = !mobileOpen"
          >
            <el-icon :size="18"><Menu /></el-icon>
          </button>
          <div class="hn-title-block">
            <h1 class="hn-page-title">{{ currentTitle }}</h1>
          </div>
        </div>

        <div class="hn-topbar-right">
          <div class="hn-range-scroll">
            <el-radio-group
              v-model="selectedRange"
              size="small"
              class="hn-range-group"
              @change="onRangeChange"
            >
              <el-radio-button value="15m">15分</el-radio-button>
              <el-radio-button value="1h">1小时</el-radio-button>
              <el-radio-button value="6h">6小时</el-radio-button>
              <el-radio-button value="24h">24小时</el-radio-button>
              <el-radio-button value="7d">7天</el-radio-button>
              <el-radio-button value="30d">30天</el-radio-button>
            </el-radio-group>
          </div>

          <el-popover placement="bottom-end" :width="340" trigger="click">
            <template #reference>
              <el-button
                size="small"
                class="hn-custom-btn"
                :type="app.timeRange === 'custom' ? 'primary' : 'default'"
              >
                自定义时段
              </el-button>
            </template>
            <div class="stack-12">
              <div style="font-weight: 600; font-size: 14px">选择自定义时间范围</div>
              <el-date-picker
                v-model="customDates"
                type="datetimerange"
                range-separator="至"
                start-placeholder="开始时间"
                end-placeholder="结束时间"
                size="small"
                style="width: 100%"
              />
              <el-button type="primary" size="small" @click="applyCustomRange">应用时间段</el-button>
            </div>
          </el-popover>

          <el-button
            v-if="!app.authenticated"
            type="primary"
            size="small"
            class="hn-login-top-btn"
            @click="goLogin"
          >
            登录管理
          </el-button>

          <el-tooltip :content="app.dark ? '切换浅色主题' : '切换深色主题'" placement="bottom">
            <button
              type="button"
              class="hn-icon-btn"
              :aria-label="app.dark ? '切换浅色主题' : '切换深色主题'"
              @click="app.toggleTheme()"
            >
              <el-icon :size="15"><Sunny v-if="app.dark" /><Moon v-else /></el-icon>
            </button>
          </el-tooltip>
        </div>
      </header>

      <main ref="contentEl" class="hn-content" @scroll.passive="onContentScroll">
        <div class="hn-content-inner">
          <router-view />
        </div>
      </main>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  Odometer,
  TrendCharts,
  Aim,
  Connection,
  Monitor,
  Timer,
  Share,
  Cpu,
  WarningFilled,
  Bell,
  Document,
  Setting,
  Menu,
  Sunny,
  Moon,
} from '@element-plus/icons-vue'
import { useAppStore, type TimeRangeKey } from '@/stores/app'

const route = useRoute()
const router = useRouter()
const app = useAppStore()
const mobileOpen = ref(false)
const isScrolled = ref(false)
const contentEl = ref<HTMLElement | null>(null)
const selectedRange = ref<string>(app.timeRange === 'custom' ? '' : app.timeRange)
const customDates = ref<[Date, Date] | null>(null)

interface NavItem {
  path: string
  label: string
  icon: any
  badge?: string
}

const navGroups: Array<{ title: string; items: NavItem[] }> = [
  {
    title: '实时监测',
    items: [
      { path: '/overview', label: '网络总览', icon: Odometer },
      { path: '/quality', label: '网络质量', icon: TrendCharts },
      { path: '/targets', label: '探测目标', icon: Aim },
    ],
  },
  {
    title: '协议与路径',
    items: [
      { path: '/dns', label: 'DNS分析', icon: Connection },
      { path: '/http', label: '应用体验', icon: Monitor },
      { path: '/routing', label: '路由分析', icon: Share },
    ],
  },
  {
    title: '运维与治理',
    items: [
      { path: '/incidents', label: '故障中心', icon: WarningFilled },
      { path: '/alerts', label: '告警中心', icon: Bell },
      { path: '/reports', label: '质量报告', icon: Document },
    ],
  },
  {
    title: '扩展与系统',
    items: [
      { path: '/speedtest', label: '宽带测速', icon: Timer, badge: 'P3' },
      { path: '/devices', label: '网络设备', icon: Cpu, badge: 'P3' },
      { path: '/settings', label: '系统设置', icon: Setting },
    ],
  },
]

const currentTitle = computed(() => (route.meta.title as string) || 'HomeNet Monitor')

watch(
  () => app.timeRange,
  (v) => {
    selectedRange.value = v === 'custom' ? '' : v
  }
)

watch(
  () => route.path,
  () => {
    if (contentEl.value) {
      contentEl.value.scrollTop = 0
      isScrolled.value = false
    }
  }
)

function onContentScroll() {
  isScrolled.value = (contentEl.value?.scrollTop || 0) > 8
}

function onRangeChange(val: string | number | boolean | undefined) {
  if (typeof val === 'string' && val) {
    app.setTimeRange(val as TimeRangeKey)
  }
}

function applyCustomRange() {
  if (!customDates.value || customDates.value.length !== 2) return
  app.setTimeRange('custom', customDates.value[0].getTime(), customDates.value[1].getTime())
}

async function onLogout() {
  await app.logout()
  router.replace('/login')
}

function goLogin() {
  mobileOpen.value = false
  router.push('/login')
}
</script>

<style scoped>
.hn-shell {
  display: flex;
  height: 100vh;
  height: 100dvh;
  overflow: hidden;
  background: var(--hn-bg);
}

.hn-sidebar {
  width: 232px;
  flex-shrink: 0;
  background: var(--hn-sidebar-bg);
  border-right: 1px solid var(--hn-border);
  display: flex;
  flex-direction: column;
  z-index: 40;
}

.hn-brand {
  display: flex;
  align-items: center;
  gap: 11px;
  padding: 15px 16px;
  border-bottom: 1px solid var(--hn-border);
  text-decoration: none;
  color: inherit;
}

.hn-logo {
  width: 34px;
  height: 34px;
  border-radius: 7px;
  background: var(--hn-accent-soft);
  border: 1px solid var(--hn-accent-border);
  color: var(--hn-accent);
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.hn-brand-copy {
  min-width: 0;
}

.hn-brand-title {
  font-weight: 700;
  font-size: 15px;
  letter-spacing: -0.02em;
  color: var(--hn-text);
  line-height: 1.25;
}

.hn-brand-sub {
  font-size: 12px;
  color: var(--hn-text-dim);
  margin-top: 2px;
}

.hn-nav {
  flex: 1;
  overflow-y: auto;
  padding: 12px 10px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.hn-nav-group {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.hn-nav-group-label {
  font-size: 12px;
  font-weight: 600;
  color: var(--hn-text-dim);
  padding: 0 10px 4px;
}

.hn-nav-item {
  position: relative;
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 10px;
  border-radius: 6px;
  color: var(--hn-text-muted);
  text-decoration: none;
  font-size: 13.5px;
  font-weight: 500;
  transition: background-color 150ms var(--hn-ease), color 150ms var(--hn-ease);
}

.hn-nav-item:hover {
  background: var(--hn-surface-hover);
  color: var(--hn-text);
}

.hn-nav-item.active {
  background: var(--hn-accent-soft);
  color: var(--hn-accent);
  font-weight: 600;
}

.hn-nav-item.active::before {
  content: "";
  position: absolute;
  left: 0;
  top: 6px;
  bottom: 6px;
  width: 2.5px;
  border-radius: 2px;
  background: var(--hn-accent);
}

.hn-nav-icon {
  font-size: 16px;
  flex-shrink: 0;
}

.hn-nav-label {
  flex: 1;
  min-width: 0;
}

.hn-nav-badge {
  font-size: 11px;
  padding: 1px 6px;
  border-radius: 4px;
  background: var(--hn-surface-alt);
  border: 1px solid var(--hn-border);
  color: var(--hn-text-dim);
  font-family: var(--hn-mono);
  line-height: 1.4;
}

.hn-sidebar-foot {
  padding: 12px 14px;
  border-top: 1px solid var(--hn-border);
  display: flex;
  flex-direction: column;
  gap: 8px;
  font-size: 13px;
  color: var(--hn-text-muted);
}

.hn-live-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.hn-live-text {
  font-size: 13px;
}

.hn-user-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.hn-user-name {
  font-size: 13px;
  color: var(--hn-text);
}

.hn-logout-btn {
  font-size: 13px;
  color: var(--hn-text-dim);
}

.hn-main {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

.hn-topbar {
  min-height: 54px;
  flex-shrink: 0;
  background: var(--hn-surface);
  border-bottom: 1px solid var(--hn-border);
  padding: 8px 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  z-index: 20;
  transition: border-color 180ms var(--hn-ease), box-shadow 180ms var(--hn-ease);
}

.hn-topbar.scrolled {
  border-bottom-color: var(--hn-border-strong);
  box-shadow: 0 4px 16px rgba(0, 0, 0, 0.14);
}

.hn-topbar-left {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}

.hn-title-block {
  min-width: 0;
}

.hn-page-title {
  margin: 0;
  font-size: 17px;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: var(--hn-text);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.hn-topbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.hn-range-scroll {
  display: flex;
  align-items: center;
  min-width: 0;
}

.hn-range-group {
  flex-wrap: nowrap;
  display: inline-flex;
}

.hn-login-top-btn {
  flex-shrink: 0;
}

.hn-icon-btn {
  width: 30px;
  height: 30px;
  border-radius: 6px;
  border: 1px solid var(--hn-border);
  background: var(--hn-surface-alt);
  color: var(--hn-text-muted);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
  flex-shrink: 0;
  transition: background-color 150ms var(--hn-ease), border-color 150ms var(--hn-ease), color 150ms var(--hn-ease);
}

.hn-icon-btn:hover {
  background: var(--hn-surface-hover);
  border-color: var(--hn-border-strong);
  color: var(--hn-text);
}

.hn-menu-btn {
  display: none;
}

.hn-content {
  flex: 1;
  overflow-y: auto;
  overflow-x: hidden;
  padding: 16px 20px 28px;
}

.hn-content-inner {
  max-width: 1760px;
  margin: 0 auto;
  min-width: 0;
}

.hn-backdrop {
  display: none;
}

@media (max-width: 960px) {
  .hn-menu-btn {
    display: inline-flex;
  }
  .hn-sidebar {
    position: fixed;
    left: -244px;
    top: 0;
    bottom: 0;
    transition: left 200ms var(--hn-ease);
  }
  .hn-sidebar.open {
    left: 0;
  }
  .hn-backdrop {
    display: block;
    position: fixed;
    inset: 0;
    background: rgba(4, 8, 15, 0.62);
    backdrop-filter: blur(2px);
    z-index: 30;
  }
  .hn-topbar {
    padding: 8px 14px;
    flex-wrap: wrap;
    row-gap: 8px;
  }
  .hn-topbar-left {
    flex: 1 1 auto;
  }
  .hn-topbar-right {
    width: 100%;
    justify-content: space-between;
    gap: 6px;
  }
  .hn-range-scroll {
    flex: 1 1 auto;
    overflow-x: auto;
    scrollbar-width: none;
  }
  .hn-range-scroll::-webkit-scrollbar {
    display: none;
  }
  .hn-custom-btn {
    display: none;
  }
  .hn-content {
    padding: 12px 12px 24px;
  }
}
</style>
