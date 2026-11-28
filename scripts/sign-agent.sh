#!/usr/bin/env bash
# 为指定主机签发 Agent 客户端证书。用法: ./sign-agent.sh <host_id> [天数]
set -euo pipefail
HOST_ID="${1:?用法: sign-agent.sh <host_id> [有效期天数]}"
DAYS="${2:-3650}"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERTS_DIR="${DIR}/../certs"
AGENT_DIR="${CERTS_DIR}/agents/${HOST_ID}"

if [ ! -f "$CERTS_DIR/ca.key" ]; then
  echo "错误: 请先运行 gen-certs.sh 生成 CA"; exit 1
fi
mkdir -p "$AGENT_DIR"
echo "签发 Agent 证书: host_id=${HOST_ID}, 有效期=${DAYS}天"
openssl genrsa -out "$AGENT_DIR/agent.key" 2048 2>/dev/null
# CommonName 即为主机身份，Server 端据此校验
openssl req -new -key "$AGENT_DIR/agent.key" -subj "/CN=${HOST_ID}" -out "$AGENT_DIR/agent.csr" 2>/dev/null
cat > "$AGENT_DIR/.ext" <<EOF
extendedKeyUsage=clientAuth
EOF
openssl x509 -req -in "$AGENT_DIR/agent.csr" -CA "$CERTS_DIR/ca.crt" -CAkey "$CERTS_DIR/ca.key" \
  -CAcreateserial -days "$DAYS" -sha256 -extfile "$AGENT_DIR/.ext" -out "$AGENT_DIR/agent.crt" 2>/dev/null
cp "$CERTS_DIR/ca.crt" "$AGENT_DIR/ca.crt"
rm -f "$AGENT_DIR/agent.csr" "$AGENT_DIR/.ext"
echo "完成: $AGENT_DIR"
