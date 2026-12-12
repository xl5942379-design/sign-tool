#!/usr/bin/env bash
# 去水印 API 总站 · 一键部署（Ubuntu / Debian，Nginx + PHP-FPM + MySQL）
# 用法：
#   curl -fsSL <这个脚本的地址> | sudo bash
# 或者已经自己把源码传上去了：
#   sudo ZIP_PATH=/root/watermark.zip bash install-wm.sh
set -euo pipefail

ZIP_URL="${ZIP_URL:-}"
ZIP_PATH="${ZIP_PATH:-}"
APP_DIR="${APP_DIR:-/var/www/watermark}"
DB_NAME="${DB_NAME:-watermark}"
DB_USER="${DB_USER:-watermark}"

say() { printf '\n\033[1;33m==> %s\033[0m\n' "$*"; }
die() { printf '\n\033[1;31m[失败] %s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" = "0" ] || die "要用 root 跑：前面加 sudo"

[ -r /etc/os-release ] || die "读不到 /etc/os-release，这个脚本只支持 Ubuntu / Debian"
. /etc/os-release
say "系统：$PRETTY_NAME"

case "$ID" in
  ubuntu|debian) ;;
  *) die "只支持 Ubuntu / Debian，你这是 $ID" ;;
esac

export DEBIAN_FRONTEND=noninteractive

say "装基础软件（nginx / mysql / unzip）"
apt-get update -qq
apt-get install -y -qq nginx mysql-server unzip curl ca-certificates lsb-release gnupg >/dev/null

say "检查 PHP"
php_ok() {
  command -v php >/dev/null 2>&1 || return 1
  [ "$(php -r 'echo PHP_MAJOR_VERSION;' 2>/dev/null || echo 0)" -ge 8 ]
}

if php_ok; then
  echo "已有 PHP $(php -r 'echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;')"
else
  say "先试系统自带的 PHP"
  apt-get install -y -qq php-fpm php-mysql php-curl php-mbstring php-xml php-zip php-gd >/dev/null 2>&1 || true
fi

if ! php_ok; then
  say "系统源里没有 PHP 8，加第三方源装 8.1"
  apt-get install -y -qq software-properties-common >/dev/null
  if [ "$ID" = "ubuntu" ]; then
    add-apt-repository -y ppa:ondrej/php >/dev/null 2>&1 || true
  else
    curl -fsSL https://packages.sury.org/php/apt.gpg -o /usr/share/keyrings/sury-php.gpg
    echo "deb [signed-by=/usr/share/keyrings/sury-php.gpg] https://packages.sury.org/php/ $(lsb_release -sc) main" \
      > /etc/apt/sources.list.d/sury-php.list
  fi
  apt-get update -qq
  apt-get install -y -qq php8.1-fpm php8.1-mysql php8.1-curl php8.1-mbstring \
    php8.1-xml php8.1-zip php8.1-gd >/dev/null || die "PHP 8.1 装不上（老系统可能没有对应的源）"
fi

command -v php >/dev/null || die "PHP 没装上"
PHP_VER=$(php -r 'echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;')
PHP_MAJOR=$(php -r 'echo PHP_MAJOR_VERSION;')
[ "$PHP_MAJOR" -ge 8 ] || die "PHP 版本太低（$PHP_VER），这套程序要 8.0 以上"
say "PHP $PHP_VER 就绪"

for m in curl pdo_mysql mbstring json; do
  php -m | grep -qi "^$m$" || die "PHP 缺扩展：$m"
done
FPM_SOCK="/run/php/php${PHP_VER}-fpm.sock"
[ -S "$FPM_SOCK" ] || FPM_SOCK=$(ls /run/php/*.sock 2>/dev/null | head -1)
[ -S "$FPM_SOCK" ] || die "找不到 php-fpm 的 socket"

say "准备数据库"
DB_PASS=$(tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 20)
mysql <<SQL
CREATE DATABASE IF NOT EXISTS \`$DB_NAME\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '$DB_USER'@'localhost' IDENTIFIED BY '$DB_PASS';
ALTER USER '$DB_USER'@'localhost' IDENTIFIED BY '$DB_PASS';
GRANT ALL PRIVILEGES ON \`$DB_NAME\`.* TO '$DB_USER'@'localhost';
FLUSH PRIVILEGES;
SQL

say "放源码到 $APP_DIR"
if [ -d "$APP_DIR/storage" ]; then
  say "保留原来的 storage 目录"
  mv "$APP_DIR/storage" /tmp/wm-storage-keep
fi
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR"
if [ -n "$ZIP_PATH" ]; then
  [ -f "$ZIP_PATH" ] || die "找不到 $ZIP_PATH"
  cp "$ZIP_PATH" /tmp/wm-src.zip
else
  [ -n "$ZIP_URL" ] || die "没给源码：用 ZIP_URL=... 或 ZIP_PATH=... 指定"
  say "下载源码"
  curl -fL --retry 3 -o /tmp/wm-src.zip "$ZIP_URL"
fi
unzip -q -o /tmp/wm-src.zip -d /tmp/wm-extract
# zip 里可能套了一层目录，自动找 bootstrap.php 所在位置
SRC=$(dirname "$(find /tmp/wm-extract -maxdepth 3 -name bootstrap.php | head -1)")
[ -n "$SRC" ] || die "包里没找到 bootstrap.php"
cp -a "$SRC"/. "$APP_DIR"/
if [ -d /tmp/wm-storage-keep ]; then
  rm -rf "$APP_DIR/storage"
  mv /tmp/wm-storage-keep "$APP_DIR/storage"
fi
rm -rf /tmp/wm-extract

say "写数据库配置"
cat > "$APP_DIR/config/database.php" <<PHP
<?php
return [
    'host'     => '127.0.0.1',
    'port'     => 3306,
    'dbname'   => '$DB_NAME',
    'username' => '$DB_USER',
    'password' => '$DB_PASS',
    'charset'  => 'utf8mb4',
];
PHP

say "调优 PHP-FPM 和 opcache"
cat > /etc/php/$PHP_VER/fpm/conf.d/99-watermark.ini <<'INI'
memory_limit = 256M
max_execution_time = 120
upload_max_filesize = 32M
post_max_size = 32M
opcache.enable = 1
opcache.memory_consumption = 128
opcache.max_accelerated_files = 20000
opcache.validate_timestamps = 1
opcache.revalidate_freq = 2
INI
# 进程数按内存给：1G 机器给 8 个，越大越多
MEM_MB=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
if [ "$MEM_MB" -lt 1200 ]; then MAX_CH=6; START_CH=2; elif [ "$MEM_MB" -lt 2500 ]; then MAX_CH=12; START_CH=4; else MAX_CH=24; START_CH=6; fi
sed -i "s/^pm.max_children.*/pm.max_children = $MAX_CH/" /etc/php/$PHP_VER/fpm/pool.d/www.conf
sed -i "s/^pm.start_servers.*/pm.start_servers = $START_CH/" /etc/php/$PHP_VER/fpm/pool.d/www.conf

say "写 nginx 站点"
rm -f /etc/nginx/sites-enabled/default
cat > /etc/nginx/sites-available/watermark <<NGINX
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    root $APP_DIR;
    index index.html index.php;

    client_max_body_size 32m;
    gzip on;
    gzip_min_length 1k;
    gzip_comp_level 4;
    gzip_types text/plain text/css application/json application/javascript text/javascript image/svg+xml;

    # 大背景图和静态资源走缓存
    location ~* \.(jpg|jpeg|png|gif|ico|svg|webp|css|js|woff2)\$ {
        expires 7d;
        add_header Cache-Control "public";
        access_log off;
        try_files \$uri =404;
    }

    location /api/v1/ {
        try_files \$uri /api/v1/index.php?\$query_string;
    }

    location ~ ^/(config|src|database)/ {
        deny all;
    }

    location ~ \.php\$ {
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:$FPM_SOCK;
        fastcgi_read_timeout 120s;
    }
}
NGINX
ln -sf /etc/nginx/sites-available/watermark /etc/nginx/sites-enabled/watermark

say "权限"
chown -R www-data:www-data "$APP_DIR"
find "$APP_DIR" -type d -exec chmod 755 {} \;
find "$APP_DIR" -type f -exec chmod 644 {} \;
chmod -R 775 "$APP_DIR/storage"
rm -f "$APP_DIR/storage/installed.lock"

say "重启服务"
systemctl restart "php${PHP_VER}-fpm"
systemctl enable --now "php${PHP_VER}-fpm" >/dev/null 2>&1 || true
systemctl restart nginx
systemctl enable nginx >/dev/null 2>&1 || true
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow 80/tcp >/dev/null 2>&1 || true
fi

say "初始化数据库（导入表 + 建管理员）"
curl -fsS -m 120 "http://127.0.0.1/migrate.php" -o /tmp/migrate.html || true
if [ -f "$APP_DIR/storage/installed.lock" ]; then
  echo "数据库导入完成，管理员 admin / admin123"
else
  echo "数据库好像没导进去，下面是迁移页返回的内容："
  head -c 600 /tmp/migrate.html 2>/dev/null || true
  echo
  echo "手动再跑一次：curl 'http://127.0.0.1/migrate.php'"
fi

say "自检"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -m 10 http://127.0.0.1/ || echo 000)
echo "首页 HTTP $CODE"
curl -s -m 10 "http://127.0.0.1/api/v1/detect?url=https://v.douyin.com/test/" | head -c 200 || true
echo
curl -s -o /dev/null -w '后台 /dkewl/ HTTP %{http_code}\n' -m 10 http://127.0.0.1/dkewl/ || true

IP=$(curl -s -m 5 https://api.ipify.org 2>/dev/null || echo "你的服务器IP")
cat <<TXT

========================================
装好了

  首页    http://$IP/
  接口文档 http://$IP/docs.html
  后台    http://$IP/dkewl/      账号 admin / admin123（进去立刻改）

  数据库  $DB_NAME / $DB_USER
  密码    $DB_PASS（也写在 $APP_DIR/config/database.php）

如果首页打不开，去云控制台安全组放行 80 端口。
========================================
TXT
