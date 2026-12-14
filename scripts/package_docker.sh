#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
VERSION="${1:-v2.2.0}"

mkdir -p "${DIST_DIR}"

package_arch() {
  local arch="$1"
  local platform="linux/${arch}"
  local image_tag="smtpp-server:${VERSION}-${arch}"
  local bundle_name="smtpp-server-docker-${arch}"
  local stage_dir="${DIST_DIR}/${bundle_name}"
  local image_tar="${stage_dir}/smtpp-server-image-${arch}.tar"

  echo "==> [1/3] Building ${platform} Docker image (${image_tag})..."
  rm -rf "${stage_dir}"
  mkdir -p "${stage_dir}/config/certs"

  docker buildx build \
    --platform "${platform}" \
    --tag "${image_tag}" \
    --output "type=docker,dest=${image_tar}" \
    "${ROOT_DIR}"

  echo "==> [2/3] Generating turnkey deployment files for ${arch}..."
  cp "${ROOT_DIR}/config/server.template.toml" "${stage_dir}/config/server.toml"
  cp "${ROOT_DIR}/config/server_a.toml" "${stage_dir}/config/server_a.example.toml"
  cp "${ROOT_DIR}/config/server_b.toml" "${stage_dir}/config/server_b.example.toml"

  cat > "${stage_dir}/docker-compose.yml" <<EOF
services:
  smtpp-server:
    image: ${image_tag}
    container_name: smtpp-server
    restart: unless-stopped
    ports:
      - "36001:36001"
    extra_hosts:
      - "host.docker.internal:host-gateway"
    environment:
      - RUST_LOG=info,smtpp_server=info
      - TZ=Asia/Shanghai
    volumes:
      - ./config:/etc/smtpp:ro
    command: ["--config", "/etc/smtpp/server.toml", "--sync-on-start"]
EOF

  cat > "${stage_dir}/deploy.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
cd "\$(dirname "\${BASH_SOURCE[0]}")"

ACTION="\${1:-up}"

case "\${ACTION}" in
  load)
    echo "Loading offline Docker image (${image_tag})..."
    docker load -i "./smtpp-server-image-${arch}.tar"
    ;;
  up|start)
    echo "Loading offline Docker image (${image_tag})..."
    docker load -i "./smtpp-server-image-${arch}.tar"
    echo "Starting smtpp-server container..."
    docker compose up -d
    docker compose ps
    ;;
  down|stop)
    docker compose down
    ;;
  logs)
    docker compose logs -f --tail=100
    ;;
  restart)
    docker compose restart
    ;;
  *)
    echo "Usage: ./deploy.sh [up|load|down|logs|restart]"
    exit 1
    ;;
esac
EOF
  chmod +x "${stage_dir}/deploy.sh"

  cat > "${stage_dir}/DEPLOY.md" <<EOF
# SMTPP Rust Server 离线 Docker 部署包 (${arch})

- **适用架构**：\`linux/${arch}\`
- **镜像标签**：\`${image_tag}\`
- **代理模式**：出站 TCP/HTTP 慢通信代理（\`[[routes]]\` 中 \`ports\` 仅限制连接的目标端口；来源限制 \`source_ips\`/\`source_ports\`/\`allowed_sources\` 独立可选，默认均不限制）
- **内部协议**：IMBP/2.0（45 MiB 二进制文件附件 + ChaCha20-Poly1305 + 盲化标题标签）

## 快速部署步骤

1. **上传并解压部署包到目标 \`${arch}\` 服务器**：
   \`\`\`bash
   tar -xzf ${bundle_name}.tar.gz
   cd ${bundle_name}
   \`\`\`

2. **修改配置文件 \`config/server.toml\`**：
   - 设置本节点 \`node_id\`（如 \`server_a\`）与对端 \`peer_nodes\`（如 \`["server_b"]\`）
   - 若需从容器代理访问宿主机 \`localhost\` 上开放的端口服务，取消 \`[node]\` 下 \`localhost_alias = "host.docker.internal"\` 的注释
   - 填入共享邮箱 IMAPS 地址、账号密码及两端一致的 64 位十六进制 \`psk_hex\`
   - 配置 \`ws.auth_token\`（如需开启 \`wss://\`，将证书放入 \`config/certs/\` 并设置 \`tls_cert_path = "/etc/smtpp/certs/server.crt"\`）
   - 填写静态目标路由表 \`[[routes]]\`（\`ports\` 仅限制目标端口；来源限制字段按需选配，默认不限制）

3. **一键导入离线镜像并启动服务**：
   \`\`\`bash
   ./deploy.sh up
   \`\`\`

4. **常用运维命令**：
   - 查看实时日志：\`./deploy.sh logs\`
   - 修改配置后重启：\`./deploy.sh restart\`
   - 停止并移除容器：\`./deploy.sh down\`
EOF

  echo "==> [3/3] Compressing ${DIST_DIR}/${bundle_name}.tar.gz..."
  tar -C "${DIST_DIR}" -czf "${DIST_DIR}/${bundle_name}.tar.gz" "${bundle_name}"
  rm -rf "${stage_dir}"
  ls -lh "${DIST_DIR}/${bundle_name}.tar.gz"
}

package_arch "arm64"
package_arch "amd64"

echo ""
echo "All multi-arch Docker deployment packages generated in ${DIST_DIR}:"
ls -lh "${DIST_DIR}"/smtpp-server-docker-*.tar.gz
