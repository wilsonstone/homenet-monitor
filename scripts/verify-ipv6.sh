#!/usr/bin/env bash
# IPv6 探测能力验收脚本（供具备公网 IPv6 的 Linux 宿主机运行验证）
set -euo pipefail

BASE_URL="${1:-http://127.0.0.1:8080}"
TOKEN="${2:-}"

if [ -z "${TOKEN}" ]; then
  echo "用法: $0 <BASE_URL> <BEARER_TOKEN>"
  echo "示例: $0 http://127.0.0.1:8080 eyJ1aWQi..."
  exit 1
fi

echo "1) 验证本机公网 IPv6 路由..."
ip -6 route show default || echo "[提示] 未检测到 IPv6 默认路由"

echo "2) 调用 HomeNet Monitor 实时测试 IPv6 ICMP (2400:3200::1)..."
curl -sS -X POST "${BASE_URL}/api/v1/targets/test" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"name":"IPv6测试","probe_type":"icmp","address":"2400:3200::1","ip_version":"ipv6","packet_count":3,"timeout_ms":2500}' | python3 -m json.tool

echo "3) 调用 HomeNet Monitor 实时测试 DNS AAAA 记录..."
curl -sS -X POST "${BASE_URL}/api/v1/targets/test" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"name":"AAAA测试","probe_type":"dns","address":"223.5.5.5","port":53,"dns_protocol":"udp","dns_query_domain":"www.baidu.com","dns_record_type":"AAAA","timeout_ms":3000}' | python3 -m json.tool
