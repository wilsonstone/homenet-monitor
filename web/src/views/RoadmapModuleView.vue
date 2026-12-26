<template>
  <div class="panel">
    <div class="panel-header">
      <div>
        <div class="panel-title">{{ meta.title }}</div>
        <div class="panel-subtitle">按阶段演进交付 · 当前后端版本 {{ version }}</div>
      </div>
      <el-tag type="info">{{ meta.phase }}</el-tag>
    </div>

    <el-alert
      type="info"
      :closable="false"
      show-icon
      :title="`本模块属于「${meta.phase}」交付范围，当前阶段（Phase 1 MVP）未启用虚假演示数据。`"
      style="margin-bottom: 14px"
    />

    <p style="color: var(--hn-text-muted); line-height: 1.7; margin: 0 0 12px">{{ meta.desc }}</p>

    <div style="font-weight: 600; margin-bottom: 6px">规划实现清单：</div>
    <ul style="margin: 0; padding-left: 18px; color: var(--hn-text-muted); line-height: 1.8">
      <li v-for="item in meta.items" :key="item">{{ item }}</li>
    </ul>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { api } from '@/api/client'

const route = useRoute()
const version = ref('0.1.0-phase1')

const modules: Record<string, { title: string; phase: string; desc: string; items: string[] }> = {
  routing: {
    title: '路由追踪与路径变化分析',
    phase: '第二阶段 (Phase 2)',
    desc: '集成 MTR / Traceroute（IPv4/IPv6、ICMP/TCP/UDP），支持手动、定时与故障自动触发，结合离线 ASN/GeoIP 数据库追踪跳数与路径变更，并正确过滤中间节点 ICMP 限速造成的误判。',
    items: [
      'IPv4/IPv6 逐跳时延、抖动、丢包率与 ASN/运营商识别',
      '历史路径 Diff 对比、疑似跨网节点与异常绕行提示（附判断依据与置信度）',
      '故障发生时自动触发取证并写入故障现场快照',
    ],
  },
  speedtest: {
    title: '宽带测速与 Bufferbloat 缓冲膨胀测试',
    phase: '第三阶段 (Phase 3)',
    desc: '提供 Speedtest CLI 适配器、iperf3 与自定义 HTTP 测速，自动测速默认关闭并支持高负载自动避让与测速期间数据打标（load_test_tag），避免将主动测速误判为运营商拥塞。',
    items: [
      '签约带宽达标率统计、每日流量预算上限与早晚高峰对比',
      'Bufferbloat 空闲/下载满载/上传满载/双向满载 RTT 增量评估（A+~F 可配置评级）',
      'SQM / CAKE / FQ-CoDel 优化建议',
    ],
  },
  devices: {
    title: '家庭网络设备 SNMP 与公网 IP 监测',
    phase: '第三阶段 (Phase 3)',
    desc: '通过只读 SNMP v2c/v3（IF-MIB / ifXTable 64位计数器 / HOST-RESOURCES-MIB）采集路由器/软路由/OpenWrt 的 WAN/LAN 实时速率与错误包，并结合公网 IPv4/IPv6 与 CGNAT 识别。',
    items: [
      '64位流量计数器、设备重启与计数器回绕正确处理',
      'OpenWrt / iStoreOS 扩展适配与无 SNMP 独立运行兼容',
      '公网 IPv4/IPv6 变化历史与路由器 WAN 口对照疑似 CGNAT 检测',
    ],
  },
}

const meta = computed(() => modules[(route.meta.moduleKey as string) || 'routing'] || modules.routing)

onMounted(async () => {
  const info = await api.get<any>('/api/v1/system/info').catch(() => null)
  if (info?.version) version.value = info.version
})
</script>
