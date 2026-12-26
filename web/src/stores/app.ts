import { defineStore } from 'pinia'
import { api } from '@/api/client'

export type TimeRangeKey = '15m' | '1h' | '6h' | '24h' | '7d' | '30d' | 'custom'

export interface AuthStatus {
  initialized: boolean
  authenticated: boolean
  username: string
  version: string
  detected_gateway: string
  detected_interface: string
}

export const useAppStore = defineStore('app', {
  state: () => ({
    initialized: true,
    authenticated: false,
    username: '',
    version: '0.1.0-phase1',
    detectedGateway: '',
    detectedInterface: '',
    authChecked: false,

    dark: localStorage.getItem('hn_theme') !== 'light',
    timeRange: (localStorage.getItem('hn_range') as TimeRangeKey) || '1h',
    customFromMs: 0,
    customToMs: 0,

    sseConnected: false,
    lastEventAt: 0,
    liveTick: 0,
    eventSource: null as EventSource | null,
  }),

  getters: {
    rangeQuery(state): string {
      if (state.timeRange === 'custom' && state.customFromMs > 0 && state.customToMs > state.customFromMs) {
        return `from=${state.customFromMs}&to=${state.customToMs}`
      }
      return `range=${state.timeRange}`
    },
  },

  actions: {
    applyTheme() {
      const html = document.documentElement
      if (this.dark) {
        html.classList.add('dark')
      } else {
        html.classList.remove('dark')
      }
      const metaTheme = document.querySelector('meta[name="theme-color"]')
      if (metaTheme) {
        metaTheme.setAttribute('content', this.dark ? '#080c12' : '#f2f5f8')
      }
      localStorage.setItem('hn_theme', this.dark ? 'dark' : 'light')
    },

    toggleTheme() {
      this.dark = !this.dark
      this.applyTheme()
    },

    setTimeRange(rng: TimeRangeKey, fromMs = 0, toMs = 0) {
      this.timeRange = rng
      this.customFromMs = fromMs
      this.customToMs = toMs
      if (rng !== 'custom') {
        localStorage.setItem('hn_range', rng)
      }
    },

    async checkAuth() {
      const st = await api.get<AuthStatus>('/api/v1/auth/status')
      this.initialized = st.initialized
      this.authenticated = st.authenticated
      this.username = st.username
      this.version = st.version
      this.detectedGateway = st.detected_gateway
      this.detectedInterface = st.detected_interface
      this.authChecked = true
      if (this.authenticated) {
        this.connectSSE()
      }
      return st
    },

    async logout() {
      this.disconnectSSE()
      await api.post('/api/v1/auth/logout')
      this.authenticated = false
      this.username = ''
    },

    connectSSE() {
      if (this.eventSource) return
      const es = new EventSource('/api/v1/stream', { withCredentials: true })
      this.eventSource = es

      window.addEventListener('beforeunload', () => {
        this.disconnectSSE()
      }, { once: true })

      es.addEventListener('connected', () => {
        this.sseConnected = true
      })
      const bump = () => {
        this.sseConnected = true
        this.lastEventAt = Date.now()
        this.liveTick++
      }
      es.addEventListener('icmp_metric', bump)
      es.addEventListener('tcp_metric', bump)
      es.addEventListener('dns_metric', bump)
      es.addEventListener('http_metric', bump)
      es.addEventListener('incident_opened', bump)
      es.addEventListener('incident_resolved', bump)
      es.addEventListener('route_trace', bump)
      es.addEventListener('alert_delivery', bump)
      es.onerror = () => {
        this.sseConnected = false
      }
    },

    disconnectSSE() {
      if (this.eventSource) {
        this.eventSource.close()
        this.eventSource = null
      }
      this.sseConnected = false
    },
  },
})
