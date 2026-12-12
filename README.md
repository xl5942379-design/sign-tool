# 盘古签名

自用 iOS 签名工具。跑在自己的 Linux 服务器上，用 zsign 在本机完成签名，不需要 Mac，也不向 Apple 发任何请求。

网页界面和「盘古网盘」同一套深色黑金风格，一个登录密码，进去就能传证书、传 IPA、签名、下载或直接安装到手机。

## 安装

服务器上（Ubuntu 16.04 及以上都行，root）：

```bash
curl -fsSL https://raw.githubusercontent.com/xl5942379-design/sign-tool/main/install.sh -o /tmp/sign-install.sh
sudo SIGN_PASS=你自己定的密码 bash /tmp/sign-install.sh
```

不给 `SIGN_PASS` 会随机生成一个密码，装在 `/opt/sign/data/首次密码.txt`，脚本装完也会打印出来。

脚本会做这些事：

- 装 `build-essential libssl-dev zlib1g-dev curl tar nginx`
- 没有 Node 18+ 的话装 Node 20（用的是兼容老 glibc 的 unofficial 构建）
- 从源码编译 zsign 到 `/usr/local/bin/zsign`
- 程序放 `/opt/sign`，数据放 `/opt/sign/data`
- 注册 systemd 服务 `sign-tool`，监听 3002
- 配 nginx 反代到 80，上传上限 1GB

装完访问 `http://服务器IP/`。

## 用之前要知道的

**证书**：用你当初喂给 SideStore 的那对 p12 + mobileprovision。p12 密码就是导出时设的那个，填错只会在签名那一步报错。

**描述文件**：里面必须登记了这台手机的 UDID。页面会显示「已登记 N 台设备」或者「企业证书 · 不限设备」。如果是 0 台，签出来也装不上。

**OTA 安装**：点「安装」那个按钮走的是 `itms-services`，**必须 https**。http 页面会显示黄色提示，这时候只能用「下载」把签名包存下来，再用别的工具装。

配 https（域名先解析到这台机器）：

```bash
apt-get install -y certbot python3-certbot-nginx
certbot --nginx -d 你的域名
```

## 常用命令

```bash
systemctl status sign-tool
journalctl -u sign-tool -f
systemctl restart sign-tool
```

换登录密码：删掉 `/opt/sign/data/config.json` 里的 `passSalt/passHash`，重启服务，会重新生成；更省事的做法是 `rm -rf /opt/sign/data` 重来（证书会一起没，要重新传）。

## 数据

```
/opt/sign/data/
├── config.json          密码哈希、会话、文件列表、证书信息
├── 首次密码.txt         只在第一次启动时生成
├── certs/               cert.p12 + mobileprovision（600，只有 root 能读）
└── files/               上传的 IPA 和签好的包
```

备份 `/opt/sign/data` 一个目录就够了。列表最多保留 30 个文件，超出自动删老文件。

## 接口

工具本身只用这几个：

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/login` | 登录，发 cookie |
| GET | `/api/state` | 证书、文件、zsign 状态 |
| POST | `/api/cert` | 上传 p12 + 描述文件（base64） |
| POST | `/api/upload?name=` | 上传 IPA（原始二进制） |
| POST | `/api/sign/:id` | 开始签名，返回 jobId |
| GET | `/api/jobs/:id` | 查签名进度和日志 |
| GET | `/dl/:id.ipa` | 下载签好的包 |
| GET | `/manifest/:id.plist` | OTA 用的 manifest |
| GET | `/i/:id` | 安装页 |
| DELETE | `/api/files/:id` | 删文件 |

## 说明

只给自己用。证书存在服务器上，服务器被拿到就等于证书被拿到，建议用一个专门的证书，别用团队主证书。
