# 发布经验：secretary

> 草稿，来源 broven/infra#24 发布（2026-12-02），待 Owner 审批。
>
> 读者：下一次负责发布 secretary 的 code agent。这里只记这次实际走过的路和踩过的坑。
> 部署细节看 `deploy/README.md`，线上现状看 homelab 的 `services/secretary.md`。

## 和 Owner 打交道的规则

- 凡是会影响线上或不可逆的动作，执行前先用一句话说明「要做什么、怎么回滚」，等 Owner 回「ok」再做。
- 只回选项字母不算 ok。这次 Owner 只回了「a」，lead 又补问了一次确认。下次把「选项 + ok」写在同一条消息里一起要。
- 合并前把实现阶段自主决定的事逐条交给 Owner 确认。这次是 5 条。涉及安全边界的「无例外」类决定，要在就绪关卡就问清，不能留到实现阶段自己定。
- 对 Owner 说白话。「broker」= secretary 服务端，跑在 infra 机的 `secretary-broker-1` 容器里。

## 1. 发布前要问 Owner 的问题

**回滚风险：新旧版本不能混跑。**
旧版 broker 会把永久授权（`expires_at=0`）当成已过期删掉。所以回滚前必须先删长期授权，
并且禁止新旧版本同时跑。Owner 这次接受了这个风险。
下次还要问：这是拿线上授权做赌注的决定，不能默认。问题照抄「回滚可能删掉永久授权，接受吗」。

**配置页 token 怎么交给 Owner。**
选项：(a) 存进 Bitwarden 条目 `secretary repo-grants page token`；(b) Owner 自己 ssh 上去看。
Owner 选 a。做法是从部署机用 ssh 把 token 管道传给 `approved-secret create --field password=@stdin`，
token 不落本地盘，也不进对话。
下次默认 a，条目名沿用。

**对外地址 `PUBLIC_BASE_URL` 用 MagicDNS 名还是裸 IP。**
控制面（omarchy）上 MagicDNS 名被本地代理解析成 `198.18.x` 的 fake-ip，curl 返回 empty reply；
本机 CLI 实际用的是裸 IP `http://100.104.51.28:8787`。请 Owner 在手机上实测，能打开，
于是保留 `http://infra.tailaa7c2.ts.net:8787`。
下次默认 MagicDNS 名，但要在消息里提醒：控制面用 curl 测不通是正常的，以手机为准。

**Owner 追加的需求：导航页加「密码库授权」卡片。**
链接带 token，变量 `HOMEPAGE_VAR_SECRETARY_GRANT_TOKEN` 写进 `/data/homepage/.env`
（broven/homelab#278）。
下次默认保留这张卡片。注意：**轮换 `GRANT_PAGE_TOKEN` 时，homepage 的 `.env` 也要一起改，
然后 force-recreate homepage**，否则卡片链接失效。

## 2. 发布中遇到的意外

**控制面的 CLI 还是 v0.5.0，比当时最新的 v0.6.1 老。**
→ 原因：没有任何机制管理 CLI 版本，`install.sh` 装的是安装当时的 latest。
→ 处理：这次直接按 v0.7.0 重装。
→ 下次：升级前先跑 `approved-secret --version` 摸清现状，再决定装哪个版本。

**orca-ws 镜像构建失败。**
→ 现象：apt 找不到包，日志里是 SSL EOF / certificate verify failed。
→ 原因：apt-cacher-ng（`192.168.102.50:3142`）转发 HTTPS 源（docker / tailscale / gh）时坏掉。
→ 处理：按 Dockerfile 注释里的逃生口，用 `APT_PROXY= bash services/orca-ws/build-image.sh` 直连构建，成功。
→ 下次：先试直连。另外后台 job 的输出读过一次就清空，第一次失败的日志没留住；构建日志要重定向到 worktree 内的文件。

**Mac 从控制面 ssh 不过去。**
→ 原因：ACL 的 `tag:agent` 访问不到 Mac 的 22 端口。
→ 处理：只能请 Owner 自己在 Mac 上跑安装命令。
→ 下次：提前把 Mac 这一步单独列给 Owner，不要等最后才发现。

**长期授权由 agent 用 CLI 添加，配置页操作留给 Owner。**
→ 原因：配置页需要 Owner 手机上的 cookie。
→ 处理：lead 用
`docker exec secretary-broker-1 bun run /app/server/src/cli_admin.ts grant add --repo github.com/zerith-llc/sub2api --item "<条目>" --field password --ttl permanent --all-clients`
加授权；验收第③项（删除后需要重新审批）由 Owner 在配置页删除再加回，顺带验证了配置页本身。
→ 下次：加长期授权走 CLI；需要点配置页的验证项，提前排进 Owner 的时间。

## 3. 发布步骤速查

下面按这次的真实顺序。回滚注意：**先删长期授权，再回退版本**，否则旧版会把永久授权删掉。

1. 在合并 commit 上打 tag：

   ```sh
   git tag v0.7.0 && git push origin v0.7.0
   ```

   release workflow 产出 4 个平台的 tar.gz 和 `SHA256SUMS`。
   回滚：`git push origin :refs/tags/v0.7.0`，并删掉 release 产物。

2. 在 infra 机上取该版本源码：

   ```sh
   git clone --branch v0.7.0 https://github.com/broven/secretary.git /data/secretary/src.v0.7.0
   ```

   回滚：删掉这个目录。旧版本目录 `src.v<旧版本>` 保持不动。

3. 备份配置和 SQLite：

   ```sh
   cp -a /data/secretary/deploy.env /data/secretary/deploy.env.bak-<ts>
   docker run --rm -v secretary_broker-data:/d -v /data/secretary:/b alpine cp -a /d /b/dbbak-<ts>
   ```

   SQLite 备份要带 `-wal` / `-shm`，所以整目录拷贝，不要只拷 `.db`。
   回滚：停 broker，把 `dbbak-<ts>` 拷回卷。

4. 改 `deploy.env`：追加 `GRANT_PAGE_TOKEN`（`openssl rand -hex 32` 生成）和 `PUBLIC_BASE_URL`。
   回滚：恢复 `deploy.env.bak-<ts>`。

5. 重建 broker：

   ```sh
   cd /data/secretary/src.v0.7.0/deploy
   docker compose -p secretary --env-file /data/secretary/deploy.env \
     -f docker-compose.yml -f /data/secretary/compose.override.yml up -d --build broker
   ```

   确认 healthy，日志里出现 `repo grants page: enabled` 和 `public base URL`。
   回滚：先删长期授权，再进 `src.v<旧版本>` 目录用同一条命令重建，并恢复 `deploy.env` 备份。

6. 升级各处的 CLI：

   - 控制面：`curl -fsSL https://raw.githubusercontent.com/broven/secretary/v0.7.0/install.sh | SECRETARY_VERSION=v0.7.0 SECRETARY_SKIP_SKILL=1 sh`
   - orca-ws 镜像：homelab 的 `services/orca-ws/build-image.sh`（构建时取 latest release）
   - agent-kit：`mise run dsh:devbox:build`
   - 核对：在 j4125 上
     `docker run --rm --entrypoint /usr/local/bin/approved-secret <image> --version`
   - Mac：Owner 自己跑（见上面「Mac 从控制面 ssh 不过去」）。

   回滚：重跑旧版本的 `install.sh`，或把镜像换回旧 tag；动手前先 `approved-secret --version`。
