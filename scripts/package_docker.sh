#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
VERSION="${1:-v3.0.0}"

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
  mkdir -p "${stage_dir}/config/certs" "${stage_dir}/data"
  chmod 0777 "${stage_dir}/data"

  docker buildx build \
    --platform "${platform}" \
    --tag "${image_tag}" \
    --output "type=docker,dest=${image_tar}" \
    "${ROOT_DIR}"

  echo "==> [2/3] Generating turnkey deployment files for ${arch}..."
  cat > "${stage_dir}/config/server.toml" <<'EOF'
# =============================================================================
# SMTPP Rust Server v3.0 启动引导配置文件 (Docker 容器版)
# 所有业务协议配置 ([node] / [ws] / [mail] / [[routes]]) 均通过 Web 管理端配置并存入 SQLite
# =============================================================================

[web]
listen_addr = "0.0.0.0:36080"
password = "change-this-admin-password"
session_ttl_secs = 28800
# tls_cert_path = "/etc/smtpp/certs/admin.crt"
# tls_key_path  = "/etc/smtpp/certs/admin.key"

[database]
sqlite_path = "/var/lib/smtpp/data/smtpp.db"
retention_max_streams = 5000
retention_max_events  = 2000
EOF

  cp "${ROOT_DIR}/config/server_a.toml" "${stage_dir}/config/web-import-server_a.example.toml"
  cp "${ROOT_DIR}/config/server_b.toml" "${stage_dir}/config/web-import-server_b.example.toml"

  cat > "${stage_dir}/docker-compose.yml" <<EOF
services:
  smtpp-server:
    image: ${image_tag}
    container_name: smtpp-server
    restart: unless-stopped
    ports:
      - "36080:36080"
      - "36001:36001"
    extra_hosts:
      - "host.docker.internal:host-gateway"
    environment:
      - RUST_LOG=info,smtpp_server=info
      - TZ=Asia/Shanghai
    volumes:
      - ./config:/etc/smtpp:ro
      - ./data:/var/lib/smtpp/data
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
    mkdir -p ./data
    chmod 0777 ./data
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
# SMTPP Rust Server v3.0 离线 Docker 部署包 (${arch})

- **适用架构**：\`linux/${arch}\`
- **镜像标签**：\`${image_tag}\`
- **架构升级 (v3.0)**：
  - 内置 **Web 管理控制台**（默认端口 \`36080\`，通过 \`config/server.toml\` 中配置的静态密码登录）
  - 节点拓扑、WebSocket 鉴权、共享邮箱草稿箱、目标路由表全部迁移至 Web 管理端可视化管理，支持 **TOML / JSON 配置导入导出** 及 **对端镜像配置一键生成**
  - 运行配置、路由表、同步游标、在途 ARQ 附件账本、数据状态与流量时序统计全部持久化保存在 \`./data/smtpp.db\` **SQLite 数据库文件**中

## 快速部署步骤

1. **上传并解压部署包到目标 \`${arch}\` 服务器**：
   \`\`\`bash
   tar -xzf ${bundle_name}.tar.gz
   cd ${bundle_name}
   \`\`\`

2. **修改 \`config/server.toml\` 中的静态管理登录密码**：
   - 将 \`[web]\` 下的 \`password = "change-this-admin-password"\` 修改为您的静态管理密码。

3. **启动容器并进入 Web 管理端完成业务配置**：
   \`\`\`bash
   ./deploy.sh up
   \`\`\`
   - 浏览器访问 \`http://<服务器IP>:36080\`，输入静态密码登录。
   - 可在 **「协议与邮箱配置」** 与 **「目标路由表管理」** 中直接填写（若容器需要代理访问宿主机 \`localhost\` 端口服务，将容器宿主机映射别名设为 \`host.docker.internal\`），也可在 **「配置导入导出 & SQLite」** 中直接导入 \`config/web-import-server_a.example.toml\`，保存后无需重启容器即可热生效！

4. **常用运维命令**：
   - 查看实时日志：\`./deploy.sh logs\`
   - 重启服务：\`./deploy.sh restart\`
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
