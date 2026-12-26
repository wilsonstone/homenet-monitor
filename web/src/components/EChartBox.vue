<template>
  <div ref="container" class="echart-box" :style="{ height }" />
</template>

<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import * as echarts from 'echarts'
import type { ECharts, EChartsOption } from 'echarts'

const props = withDefaults(
  defineProps<{
    option: EChartsOption
    height?: string
  }>(),
  { height: '280px' }
)

const emit = defineEmits<{
  (e: 'chart-click', params: any): void
}>()

const container = ref<HTMLDivElement | null>(null)
let chart: ECharts | null = null
let ro: ResizeObserver | null = null

function render() {
  if (!chart) return
  chart.setOption(props.option, { notMerge: true })
}

onMounted(() => {
  if (!container.value) return
  chart = echarts.init(container.value)
  chart.on('click', (params) => emit('chart-click', params))
  render()

  ro = new ResizeObserver(() => {
    chart?.resize()
  })
  ro.observe(container.value)
})

watch(() => props.option, render, { deep: true })

onBeforeUnmount(() => {
  ro?.disconnect()
  chart?.dispose()
  chart = null
})
</script>

<style scoped>
.echart-box {
  width: 100%;
}
</style>
