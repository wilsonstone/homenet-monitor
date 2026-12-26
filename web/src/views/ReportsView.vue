<template>
  <div class="stack-12">
    <div class="panel">
      <div class="panel-header">
        <div>
          <div class="panel-title">网络质量数据导出（真实采集数据）</div>
          <div class="panel-subtitle">当前导出范围跟随顶部时间选择器；阶段三将补充定时日报/周报/月报及运营商报障专用 PDF/HTML 报告</div>
        </div>
        <div style="display: flex; gap: 8px">
          <el-button size="small" type="primary" @click="download('csv')">导出 CSV 统计表</el-button>
          <el-button size="small" @click="download('json')">导出 JSON 原始汇总</el-button>
        </div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">当前周期质量预览（区域 / IP 协议栈）</div>
      </div>
      <el-table :data="rows" size="small" stripe>
        <el-table-column prop="label" label="分组 / 协议" width="150" />
        <el-table-column prop="sample_cycles" label="探测周期数" width="110" />
        <el-table-column label="可用率" width="100">
          <template #default="{ row }"><span class="mono">{{ fmtPct(row.availability) }}</span></template>
        </el-table-column>
        <el-table-column label="平均丢包率" width="110">
          <template #default="{ row }"><span class="mono">{{ fmtPct(row.loss_rate) }}</span></template>
        </el-table-column>
        <el-table-column label="平均时延" width="110">
          <template #default="{ row }"><span class="mono">{{ fmtMs(row.avg_rtt) }}</span></template>
        </el-table-column>
        <el-table-column label="精确 P95 时延" width="120">
          <template #default="{ row }"><span class="mono">{{ fmtMs(row.p95_rtt) }}</span></template>
        </el-table-column>
        <el-table-column label="平均抖动" width="110">
          <template #default="{ row }"><span class="mono">{{ fmtMs(row.avg_jitter, 2) }}</span></template>
        </el-table-column>
      </el-table>
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref, watch } from 'vue'
import { api, fmtMs, fmtPct } from '@/api/client'
import { useAppStore } from '@/stores/app'

const app = useAppStore()
const rows = ref<any[]>([])

async function load() {
  const ov = await api.get<any>(`/api/v1/overview?${app.rangeQuery}`)
  rows.value = [
    ...(ov.region_comparison || []),
    ...(ov.ip_version_comparison || []),
  ]
}

function download(format: 'csv' | 'json') {
  window.open(`/api/v1/reports/export?format=${format}&${app.rangeQuery}`, '_blank')
}

onMounted(load)
watch(() => app.rangeQuery, load)
</script>
