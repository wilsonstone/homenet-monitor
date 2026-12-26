<template>
  <div class="hn-shell">
    <!-- Mobile backdrop -->
    <div v-if="mobileOpen" class="hn-backdrop" @click="mobileOpen = false" />

    <aside class="hn-sidebar" :class="{ open: mobileOpen }">
      <div class="hn-brand">
        <div class="hn-logo">HN</div>
        <div>
          <div class="hn-brand-title">HomeNet Monitor</div>
          <div class="hn-brand-sub">家庭宽带网络监测 · {{ app.version }}</div>
        </div>
      </div>

      <nav class="hn-nav">
        <router-link
          v-for="item in navItems"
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
      </nav>

      <div class="hn-sidebar-foot">
        <div class="hn-live-row">
          <span class="status-dot" :class="app.sseConnected ? 'healthy' : 'pending'" />
          <span>{{ app.sseConnected ? '实时推送已连接' : '轮询/重连中' }}</span>
        </div>
        <div class="hn-user-row">
          <span class="mono">{{ app.username || 'admin' }}</span>
          <el-button link size="small" type="info" @click="onLogout">退出</el-button>
        </div>
      </div>
    </aside>

    <div class="hn-main">
      <header class="hn-topbar">
        <div class="hn-topbar-left">
          <el-button class="hn-menu-btn" text @click="mobileOpen = !mobileOpen">
            <el-icon :size="18"><Menu /></el-icon>
          </el-button>
          <h1 class="hn-page-title">{{ currentTitle }}</h1>
        </div>

        <div class="hn-topbar-right">
          <el-radio-group
            v-model="selectedRange"
            size="small"
            @change="onRangeChange"
          >
            <el-radio-button value="15m">15分</el-radio-button>
            <el-radio-button value="1h">1小时</el-radio-button>
            <el-radio-button value="6h">6小时</el-radio-button>
            <el-radio-button value="24h">24小时</el-radio-button>
            <el-radio-button value="7d">7天</el-radio-button>
            <el-radio-button value="30d">30天</el-radio-button>
          </el-radio-group>

          <el-popover placement="bottom-end" :width="340" trigger="click">
            <template #reference>
              <el-button size="small" :type="app.timeRange === 'custom' ? 'primary' : 'default'">
                自定义时段
              </el-button>
            </template>
            <div class="stack-12">
              <div style="font-weight: 600">选择自定义时间范围</div>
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

          <el-tooltip :content="app.dark ? '切换浅色主题' : '切换深色主题'">
            <el-button size="small" circle @click="app.toggleTheme()">
              <el-icon><Sunny v-if="app.dark" /><Moon v-else /></el-icon>
            </el-button>
          </el-tooltip>
        </div>
      </header>

      <main class="hn-content">
        <router-view />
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
const selectedRange = ref<string>(app.timeRange === 'custom' ? '' : app.timeRange)
const customDates = ref<[Date, Date] | null>(null)

const navItems = [
  { path: '/overview', label: '网络总览', icon: Odometer },
  { path: '/quality', label: '网络质量', icon: TrendCharts },
  { path: '/targets', label: '探测目标', icon: Aim },
  { path: '/dns', label: 'DNS分析', icon: Connection },
  { path: '/http', label: '应用体验', icon: Monitor },
  { path: '/speedtest', label: '宽带测速', icon: Timer, badge: 'P3' },
  { path: '/routing', label: '路由分析', icon: Share, badge: 'P2' },
  { path: '/devices', label: '网络设备', icon: Cpu, badge: 'P3' },
  { path: '/incidents', label: '故障中心', icon: WarningFilled },
  { path: '/alerts', label: '告警中心', icon: Bell, badge: 'P2' },
  { path: '/reports', label: '质量报告', icon: Document },
  { path: '/settings', label: '系统设置', icon: Setting },
]

const currentTitle = computed(() => (route.meta.title as string) || 'HomeNet Monitor')

watch(
  () => app.timeRange,
  (v) => {
    selectedRange.value = v === 'custom' ? '' : v
  }
)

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
</script>

<style scoped>
.hn-shell {
  display: flex;
  height: 100vh;
  overflow: hidden;
  background: var(--hn-bg);
}

.hn-sidebar {
  width: 224px;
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
  gap: 10px;
  padding: 14px 16px;
  border-bottom: 1px solid var(--hn-border);
}

.hn-logo {
  width: 32px;
  height: 32px;
  border-radius: 6px;
  background: var(--hn-accent);
  color: #fff;
  font-weight: 800;
  font-size: 13px;
  display: flex;
  align-items: center;
  justify-content: center;
  letter-spacing: 0.5px;
}

.hn-brand-title {
  font-weight: 700;
  font-size: 14px;
  color: var(--hn-text);
}

.hn-brand-sub {
  font-size: 11px;
  color: var(--hn-text-dim);
}

.hn-nav {
  flex: 1;
  overflow-y: auto;
  padding: 8px;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.hn-nav-item {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 12px;
  border-radius: 5px;
  color: var(--hn-text-muted);
  text-decoration: none;
  font-size: 13px;
  transition: background 0.15s, color 0.15s;
}

.hn-nav-item:hover {
  background: var(--hn-surface-alt);
  color: var(--hn-text);
}

.hn-nav-item.active {
  background: rgba(59, 130, 246, 0.14);
  color: var(--hn-accent);
  font-weight: 600;
}

.hn-nav-icon {
  font-size: 16px;
}

.hn-nav-label {
  flex: 1;
}

.hn-nav-badge {
  font-size: 10px;
  padding: 1px 5px;
  border-radius: 3px;
  background: var(--hn-surface-alt);
  border: 1px solid var(--hn-border);
  color: var(--hn-text-dim);
  font-family: var(--hn-mono);
}

.hn-sidebar-foot {
  padding: 10px 14px;
  border-top: 1px solid var(--hn-border);
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: 12px;
  color: var(--hn-text-muted);
}

.hn-live-row {
  display: flex;
  align-items: center;
  gap: 6px;
}

.hn-user-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.hn-main {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

.hn-topbar {
  height: 52px;
  flex-shrink: 0;
  background: var(--hn-surface);
  border-bottom: 1px solid var(--hn-border);
  padding: 0 16px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.hn-topbar-left {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.hn-menu-btn {
  display: none;
}

.hn-page-title {
  margin: 0;
  font-size: 16px;
  font-weight: 600;
  white-space: nowrap;
}

.hn-topbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.hn-content {
  flex: 1;
  overflow-y: auto;
  padding: 14px 16px 24px;
}

.hn-backdrop {
  display: none;
}

@media (max-width: 900px) {
  .hn-menu-btn {
    display: inline-flex;
  }
  .hn-sidebar {
    position: fixed;
    left: -240px;
    top: 0;
    bottom: 0;
    transition: left 0.2s ease;
  }
  .hn-sidebar.open {
    left: 0;
  }
  .hn-backdrop {
    display: block;
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.5);
    z-index: 30;
  }
  .hn-topbar {
    height: auto;
    padding: 8px 12px;
    flex-wrap: wrap;
  }
}
</style>
