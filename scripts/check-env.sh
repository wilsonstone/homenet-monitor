#!/usr/bin/env bash
# HomeNet Monitor 部署环境检查脚本（适用于 Ubuntu / Debian Linux x86_64 & ARM64 及 macOS）
set -euo pipefail

echo "=================================================="
echo "  HomeNet Monitor 部署环境自检"
echo "=================================================="

OS=$(uname -s)
ARCH=$(uname -m)
echo "[系统] OS: ${OS} | Arch: ${ARCH}"
if [ -f /etc/os-release ]; then
  . /etc/os-release
  echo "[发行版] ${PRETTY_NAME:-unknown}"
fi

echo ""
echo "[硬件资源]"
if [ "${OS}" = "Linux" ]; then
  echo "  CPU 核数: $(nproc)"
  free -h | awk 'NR==1 || NR==2 {print "  " $0}'
elif [ "${OS}" = "Darwin" ]; then
  echo "  CPU 核数: $(sysctl -n hw.ncpu)"
  echo "  物理内存: $(( $(sysctl -n hw.memsize) / 1024 / 1024 / 1024 )) GB"
fi
df -h . | awk 'NR==1 || NR==2 {print "  磁盘: " $0}'

echo ""
echo "[网络与默认网关]"
if [ "${OS}" = "Linux" ]; then
  ip -4 route show default 2>/dev/null || echo "  未检测到 IPv4 默认路由"
  ip -6 route show default 2>/dev/null || echo "  未检测到 IPv6 默认路由"
  echo "  活跃网卡:"
  ip -brief addr show up 2>/dev/null | sed 's/^/    /' || true
else
  netstat -rn -f inet | grep '^default' | head -n 5 | sed 's/^/  /' || true
fi

echo ""
echo "[连通性检查]"
if ping -c 1 -W 2 223.5.5.5 >/dev/null 2>&1; then
  echo "  [OK] IPv4 ICMP 探测可用 (223.5.5.5)"
else
  echo "  [WARN] IPv4 ICMP 不可达或受限"
fi

if ping -6 -c 1 -W 2 2400:3200::1 >/dev/null 2>&1 || ping6 -c 1 2400:3200::1 >/dev/null 2>&1; then
  echo "  [OK] 公网 IPv6 ICMPv6 探测可用 (2400:3200::1)"
else
  echo "  [INFO] 当前宿主机无公网 IPv6 连通性（仅 IPv4 模式可正常运行）"
fi

echo ""
echo "[Docker 与权限检查]"
if command -v docker >/dev/null 2>&1; then
  echo "  [OK] Docker: $(docker --version)"
  if docker compose version >/dev/null 2>&1; then
    echo "  [OK] Docker Compose: $(docker compose version)"
  elif command -v docker-compose >/dev/null 2>&1; then
    echo "  [OK] docker-compose: $(docker-compose --version)"
  else
    echo "  [WARN] 未检测到 docker compose 插件（可使用单二进制方式部署）"
  fi
else
  echo "  [INFO] 未安装 Docker（可使用单二进制方式部署）"
fi

if [ "${OS}" = "Linux" ] && [ -f /proc/sys/net/ipv4/ping_group_range ]; then
  echo "  Linux ping_group_range: $(cat /proc/sys/net/ipv4/ping_group_range)"
fi

echo "=================================================="
echo "检查完成。建议在 Linux 生产环境使用 Docker Compose (CAP_NET_RAW) 或 systemd 单二进制部署。"
