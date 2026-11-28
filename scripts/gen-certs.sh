#!/usr/bin/env bash
# 生成自建 CA 与 Server 证书。用法: ./gen-certs.sh [Server公网IP]
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERTS_DIR="${DIR}/../certs"
SERVER_IP="${1:-154.89.153.169}"
mkdir -p "$CERTS_DIR/agents"

echo "[1/3] 生成 CA 根证书..."
openssl genrsa -out "$CERTS_DIR/ca.key" 2048 2>/dev/null
openssl req -x509 -new -nodes -key "$CERTS_DIR/ca.key" -sha256 -days 3650 \
  -subj "/CN=CloudPanel-Root-CA" -out "$CERTS_DIR/ca.crt" 2>/dev/null

echo "[2/3] 生成 Server 证书 (SAN: localhost, ${SERVER_IP})..."
openssl genrsa -out "$CERTS_DIR/server.key" 2048 2>/dev/null
openssl req -new -key "$CERTS_DIR/server.key" -subj "/CN=cloudpanel-server" -out "$CERTS_DIR/server.csr" 2>/dev/null
cat > "$CERTS_DIR/.server-ext" <<EOF
subjectAltName=DNS:localhost,DNS:cloudpanel-server,IP:127.0.0.1,IP:${SERVER_IP}
extendedKeyUsage=serverAuth
EOF
openssl x509 -req -in "$CERTS_DIR/server.csr" -CA "$CERTS_DIR/ca.crt" -CAkey "$CERTS_DIR/ca.key" \
  -CAcreateserial -days 3650 -sha256 -extfile "$CERTS_DIR/.server-ext" -out "$CERTS_DIR/server.crt" 2>/dev/null
rm -f "$CERTS_DIR/server.csr" "$CERTS_DIR/.server-ext"

echo "[3/3] 完成。证书目录: $CERTS_DIR"
echo "  后续用 sign-agent.sh <host_id> 为每台主机签发客户端证书。"
