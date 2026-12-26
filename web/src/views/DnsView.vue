<template>
  <div class="stack-12">
    <div class="panel">
      <div class="panel-header" style="margin-bottom: 0">
        <div style="display: flex; align-items: center; gap: 10px">
          <span class="panel-title">DNS 解析质量监测</span>
          <el-select v-model="selectedId" clearable placeholder="全部 DNS 目标" size="small" style="width: 240px" @change="load">
            <el-option v-for="t in dnsTargets" :key="t.id" :label="`${t.name} (${t.dns_protocol.toUpperCase()} ${t.dns_record_type})`" :value="t.id" />
          </el-select>
        </div>
        <el-button size="small" type="primary" @click="load">刷新</el-button>
      </div>
    </div>

    <div class="grid-2">
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">各 DNS 服务器解析耗时对比 (平均 / P95)</div>
        </div>
        <EChartBox v-if="ranking.length" :option="barOption" height="250px" />
        <el-empty v-else description="暂无 DNS 探测样本" :image-size="60" />
      </div>

      <div class="panel">
        <div class="panel-header">
          <div>
            <div class="panel-title">DNS 服务器质量汇总与状态码分布</div>
            <div class="panel-subtitle">注意：CDN 调度会导致正常的多 IP 轮换，解析地址变化仅作提示，不直接判定为 DNS 污染</div>
          </div>
        </div>
        <el-table :data="ranking" size="small" stripe>
          <el-table-column prop="name" label="目标" min-width="130" show-overflow-tooltip />
          <el-table-column label="协议/记录" width="90">
            <template #default="{ row }"><span class="mono">{{ row.protocol.toUpperCase() }}/{{ row.record_type }}</span></template>
          </el-table-column>
          <el-table-column label="均耗" width="80">
            <template #default="{ row }"><span class="mono">{{ fmtMs(row.avg_ms) }}</span></template>
          </el-table-column>
          <el-table-column label="P95" width="80">
            <template #default="{ row }"><span class="mono">{{ fmtMs(row.p95_ms) }}</span></template>
          </el-table-column>
          <el-table-column label="成功率" width="76">
            <template #default="{ row }"><span class="mono">{{ fmtPct(row.success_rate, 1) }}</span></template>
          </el-table-column>
        </el-table>
        <div style="margin-top: 10px; display: flex; gap: 8px; flex-wrap: wrap">
          <el-tag v-for="(cnt, code) in rcodeBreakdown" :key="code" :type="code === 'NOERROR' ? 'success' : 'danger'" size="small">
            {{ code }}: {{ cnt }}
          </el-tag>
        </div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">最近 DNS 解析明细记录</div>
      </div>
      <el-table :data="records.slice(-80).reverse()" size="small" stripe max-height="360">
        <el-table-column label="时间" width="155">
          <template #default="{ row }"><span class="mono">{{ formatTime(row.ts) }}</span></template>
        </el-table-column>
        <el-table-column prop="server" label="DNS 服务器" min-width="150" show-overflow-tooltip>
          <template #default="{ row }"><span class="mono">{{ row.server }}</span></template>
        </el-table-column>
        <el-table-column label="协议/记录" width="96">
          <template #default="{ row }"><span class="mono">{{ row.protocol.toUpperCase() }} · {{ row.record_type }}</span></template>
        </el-table-column>
        <el-table-column prop="domain" label="查询域名" min-width="140">
          <template #default="{ row }"><span class="mono">{{ row.domain }}</span></template>
        </el-table-column>
        <el-table-column label="状态码" width="96">
          <template #default="{ row }">
            <el-tag :type="row.success ? 'success' : 'danger'" size="small">{{ row.rcode || 'ERR' }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="耗时" width="84">
          <template #default="{ row }"><span class="mono">{{ fmtMs(row.latency_ms) }}</span></template>
        </el-table-column>
        <el-table-column prop="min_ttl" label="TTL(s)" width="70">
          <template #default="{ row }"><span class="mono">{{ row.min_ttl }}</span></template>
        </el-table-column>
        <el-table-column label="返回地址" min-width="200" show-overflow-tooltip>
          <template #default="{ row }">
            <span class="mono">{{ row.answers?.join(', ') || row.error_msg || '-' }}</span>
            <el-tag v-if="row.answer_changed" size="small" type="info" style="margin-left: 6px">地址集合变化</el-tag>
          </template>
        </el-table-column>
      </el-table>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import type { EChartsOption } from 'echarts'
import { api, fmtMs, fmtPct, formatTime } from '@/api/client'
import { useAppStore } from '@/stores/app'
import EChartBox from '@/components/EChartBox.vue'

const app = useAppStore()
const dnsTargets = ref<any[]>([])
const selectedId = ref<number | null>(null)
const records = ref<any[]>([])
const ranking = ref<any[]>([])
const rcodeBreakdown = ref<Record<string, number>>({})

const barOption = computed<EChartsOption>(() => {
  const isDark = app.dark
  const textColor = isDark ? '#95a7be' : '#475569'
  const gridColor = isDark ? 'rgba(148,168,198,0.13)' : 'rgba(100,116,139,0.2)'
  const primaryBar = isDark ? '#22d3ee' : '#0891b2'
  return {
    animation: false,
    grid: { top: 44, left: 48, right: 20, bottom: 48 },
    legend: { top: 0, left: 'center', textStyle: { color: textColor, fontSize: 12 } },
    tooltip: {
      trigger: 'axis',
      backgroundColor: isDark ? '#141c2a' : '#ffffff',
      borderColor: isDark ? '#2c3c54' : '#cbd5e1',
      textStyle: { color: isDark ? '#eef3f9' : '#0c1421', fontSize: 12.5 },
    },
    xAxis: {
      type: 'category',
      data: ranking.value.map((x) => x.name),
      axisLabel: { color: textColor, fontSize: 11.5, rotate: 12 },
      axisLine: { lineStyle: { color: gridColor } },
    },
    yAxis: {
      type: 'value',
      name: 'ms',
      nameTextStyle: { color: textColor, fontSize: 11.5 },
      axisLabel: { color: textColor, fontSize: 11.5 },
      splitLine: { lineStyle: { color: gridColor } },
    },
    series: [
      {
        name: '平均耗时',
        type: 'bar',
        barMaxWidth: 22,
        itemStyle: { color: primaryBar, borderRadius: [3, 3, 0, 0] },
        data: ranking.value.map((x) => x.avg_ms ?? 0),
      },
      {
        name: 'P95 耗时',
        type: 'bar',
        barMaxWidth: 22,
        itemStyle: { color: '#f59e0b', borderRadius: [3, 3, 0, 0] },
        data: ranking.value.map((x) => x.p95_ms ?? 0),
      },
    ],
  }
})

async function load() {
  const tgRes = await api.get<{ targets: any[] }>('/api/v1/targets?probe_type=dns')
  dnsTargets.value = tgRes.targets || []
  const q = selectedId.value ? `target_id=${selectedId.value}&${app.rangeQuery}` : app.rangeQuery
  const res = await api.get<any>(`/api/v1/metrics/dns?${q}`)
  records.value = res.records || []
  ranking.value = res.ranking || []
  rcodeBreakdown.value = res.rcode_breakdown || {}
}

onMounted(load)
watch(() => app.rangeQuery, load)
</script>
