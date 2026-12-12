#!/bin/bash
# 盘古签名 · 一键安装（Ubuntu 16.04 / 18.04 / 20.04 / 22.04 通用）
#
# 用法：把整个目录传到服务器，进目录后
#   sudo bash install.sh
# 想自己定登录密码：
#   sudo SIGN_PASS=你的密码 bash install.sh
set -e

APP_DIR=/opt/sign
SERVICE=sign-tool
PORT=3002

say() { printf "\n\033[1;33m==> %s\033[0m\n" "$1"; }
die() { printf "\n\033[1;31m✗ %s\033[0m\n" "$1"; exit 1; }

[ "$(id -u)" = "0" ] || die "要用 root 跑：sudo bash install.sh"

RAW_BASE=${RAW_BASE:-https://raw.githubusercontent.com/xl5942379-design/sign-tool/main}
SRC_DIR="$(pwd)"

say "1/6 装系统依赖"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq || true
apt-get install -y -qq curl tar make g++ pkg-config libssl-dev zlib1g-dev nginx >/dev/null 2>&1 || \
  die "装依赖失败，先跑 apt-get update 再试"

say "2/6 检查 Node.js"
NEED_NODE=1
if command -v node >/dev/null 2>&1; then
  MAJOR=$(node -v | sed 's/^v//' | cut -d. -f1)
  if [ "$MAJOR" -ge 18 ] 2>/dev/null; then
    NEED_NODE=0
    echo "已有 Node $(node -v)"
  fi
fi
if [ "$NEED_NODE" = "1" ]; then
  echo "装 Node 20（兼容老系统 glibc 的版本）"
  apt-get install -y -qq xz-utils >/dev/null 2>&1 || true
  curl -fL --retry 3 \
    https://unofficial-builds.nodejs.org/download/release/v20.18.0/node-v20.18.0-linux-x64-glibc-217.tar.xz \
    -o /tmp/node20.tar.xz || die "Node 下载失败，检查网络"
  tar -xJf /tmp/node20.tar.xz -C /tmp
  cp -a /tmp/node-v20.18.0-linux-x64-glibc-217/. /usr/local/
  ln -sf /usr/local/bin/node /usr/bin/node
  ln -sf /usr/local/bin/npm /usr/bin/npm
  node -v >/dev/null || die "Node 装完仍不可用"
  echo "已装 $(node -v)"
fi
NODE_BIN=$(command -v node)
[ -n "$NODE_BIN" ] || die "找不到 node"
echo "node 路径：$NODE_BIN"

say "3/6 编译 zsign"
if [ -x /usr/local/bin/zsign ]; then
  echo "zsign 已存在，跳过"
else
  rm -rf /tmp/zsign-src /tmp/zsign.tgz
  curl -fL --retry 3 https://github.com/zhlynn/zsign/archive/refs/heads/master.tar.gz -o /tmp/zsign.tgz \
    || die "zsign 源码下载失败（GitHub 有时很慢，重跑一次）"
  mkdir -p /tmp/zsign-src
  tar -xzf /tmp/zsign.tgz -C /tmp/zsign-src --strip-components=1
  [ -f /tmp/zsign-src/build/linux/Makefile ] || die "zsign 源码结构不对（没找到 build/linux/Makefile）"
  cd /tmp/zsign-src/build/linux
  make -j2 >/tmp/zsign-build.log 2>&1 || {
    echo "---- 编译输出（最后 30 行）----"
    tail -30 /tmp/zsign-build.log
    die "zsign 编译失败，把上面的输出发我"
  }
  BUILT=""
  for cand in /tmp/zsign-src/bin/zsign /tmp/zsign-src/build/linux/zsign; do
    if [ -x "$cand" ]; then BUILT="$cand"; break; fi
  done
  [ -n "$BUILT" ] || {
    echo "---- 编译输出（最后 30 行）----"
    tail -30 /tmp/zsign-build.log
    die "make 跑完了但没找到 zsign 可执行文件"
  }
  install -m 755 "$BUILT" /usr/local/bin/zsign
  cd "$SRC_DIR"
  echo "zsign 已装：$(/usr/local/bin/zsign --version 2>&1 | head -1)"
fi

say "4/6 下载程序到 $APP_DIR"
mkdir -p "$APP_DIR/data/files" "$APP_DIR/data/certs" "$APP_DIR/public"
curl -fL --retry 3 "$RAW_BASE/server.js" -o "$APP_DIR/server.js" || die "server.js 下载失败，检查网络"
curl -fL --retry 3 "$RAW_BASE/index.html" -o "$APP_DIR/public/index.html" || die "index.html 下载失败，检查网络"
curl -fL --retry 3 "$RAW_BASE/captcha.js" -o "$APP_DIR/captcha.js" || die "captcha.js 下载失败，检查网络"
chown -R root:root "$APP_DIR"
chmod 700 "$APP_DIR/data"
chmod 600 "$APP_DIR/data/config.json" 2>/dev/null || true

PASS_ENV=""
if [ -n "$SIGN_PASS" ]; then
  PASS_ENV="Environment=SIGN_PASS=$SIGN_PASS"
fi

say "5/6 配 systemd"
cat > /etc/systemd/system/$SERVICE.service <<EOF
[Unit]
Description=Pangu Sign Tool
After=network.target

[Service]
Type=simple
WorkingDirectory=$APP_DIR
Environment=PORT=$PORT
Environment=MAX_UPLOAD_MB=800
Environment=ZSIGN_BIN=/usr/local/bin/zsign
$PASS_ENV
ExecStart=$NODE_BIN $APP_DIR/server.js
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable $SERVICE >/dev/null 2>&1 || true
systemctl restart $SERVICE
sleep 1
systemctl is-active --quiet $SERVICE || {
  echo "---- 服务日志 ----"
  journalctl -u $SERVICE -n 30 --no-pager || true
  die "服务没起来"
}

say "6/6 配 nginx"
cat > /etc/nginx/sites-available/$SERVICE <<'EOF'
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;

    # 大 IPA 也要能传上来
    client_max_body_size 1024m;
    client_body_timeout 600s;

    location / {
        proxy_pass http://127.0.0.1:3002;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        proxy_read_timeout 600s;
        proxy_send_timeout 600s;
        proxy_request_buffering off;
    }
}
EOF
ln -sf /etc/nginx/sites-available/$SERVICE /etc/nginx/sites-enabled/$SERVICE
rm -f /etc/nginx/sites-enabled/default
nginx -t >/dev/null 2>&1 || die "nginx 配置检查失败，看 nginx -t 的输出"
systemctl reload nginx

IP=$(curl -s -m 5 https://api.ipify.org 2>/dev/null || echo "你的服务器IP")
PASS_SHOW=""
if [ -f "$APP_DIR/data/首次密码.txt" ]; then
  PASS_SHOW=$(cat "$APP_DIR/data/首次密码.txt")
fi

printf "\n\033[1;32m✅ 装好了：http://%s/\033[0m\n" "$IP"
if [ -n "$PASS_SHOW" ]; then
  printf "登录密码：\033[1;33m%s\033[0m\n" "$PASS_SHOW"
  printf "（也可以看 %s/data/首次密码.txt）\n" "$APP_DIR"
fi
cat <<EOF

常用命令：
  systemctl status $SERVICE        看状态
  journalctl -u $SERVICE -f        看日志
  systemctl restart $SERVICE       重启

下一步（想用「安装到手机」的话）：
  1. 域名解析到这台机器的 IP
  2. apt-get install -y certbot python3-certbot-nginx
  3. certbot --nginx -d 你的域名
  4. 用 https://你的域名/ 打开这个页面

证书和描述文件都存在 $APP_DIR/data/certs，权限 600。
备份这一个 data 目录就够了。
EOF
