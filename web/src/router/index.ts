import { createRouter, createWebHistory } from 'vue-router'
import { useAppStore } from '@/stores/app'

const router = createRouter({
  history: createWebHistory(),
  routes: [
    {
      path: '/login',
      name: 'login',
      component: () => import('@/views/LoginView.vue'),
      meta: { public: true, title: '登录 / 初始化' },
    },
    {
      path: '/',
      component: () => import('@/layouts/MainLayout.vue'),
      redirect: '/overview',
      children: [
        {
          path: 'overview',
          name: 'overview',
          component: () => import('@/views/OverviewView.vue'),
          meta: { publicOverview: true, title: '网络总览' },
        },
        { path: 'quality', name: 'quality', component: () => import('@/views/QualityView.vue'), meta: { title: '网络质量' } },
        { path: 'targets', name: 'targets', component: () => import('@/views/TargetsView.vue'), meta: { title: '探测目标' } },
        { path: 'dns', name: 'dns', component: () => import('@/views/DnsView.vue'), meta: { title: 'DNS分析' } },
        { path: 'http', name: 'http', component: () => import('@/views/HttpView.vue'), meta: { title: '应用体验' } },
        { path: 'speedtest', name: 'speedtest', component: () => import('@/views/RoadmapModuleView.vue'), meta: { title: '宽带测速', moduleKey: 'speedtest' } },
        { path: 'routing', name: 'routing', component: () => import('@/views/RoutingView.vue'), meta: { title: '路由分析' } },
        { path: 'devices', name: 'devices', component: () => import('@/views/RoadmapModuleView.vue'), meta: { title: '网络设备', moduleKey: 'devices' } },
        { path: 'incidents', name: 'incidents', component: () => import('@/views/IncidentsView.vue'), meta: { title: '故障中心' } },
        { path: 'alerts', name: 'alerts', component: () => import('@/views/AlertsView.vue'), meta: { title: '告警中心' } },
        { path: 'reports', name: 'reports', component: () => import('@/views/ReportsView.vue'), meta: { title: '质量报告' } },
        { path: 'settings', name: 'settings', component: () => import('@/views/SettingsView.vue'), meta: { title: '系统设置' } },
      ],
    },
  ],
})

router.beforeEach(async (to) => {
  const app = useAppStore()
  if (!app.authChecked) {
    try {
      await app.checkAuth()
    } catch {
      // backend unreachable; stay on login
    }
  }
  // First-time setup always goes to /login
  if (!app.initialized && to.name !== 'login') {
    return { name: 'login' }
  }
  // Allow public read-only overview when system is initialized
  if (to.meta.publicOverview && app.initialized) {
    return true
  }
  if (!to.meta.public && !app.authenticated) {
    return { name: 'login', query: to.fullPath && to.fullPath !== '/overview' ? { redirect: to.fullPath } : undefined }
  }
  if (to.name === 'login' && app.authenticated) {
    return { name: 'overview' }
  }
  return true
})

router.afterEach((to) => {
  const title = (to.meta.title as string) || '监控平台'
  document.title = `${title} · HomeNet Monitor`
})

export default router
