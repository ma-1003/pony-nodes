# pony-nodes 🐴 免费节点打野分享站

自动聚合公开免费节点，每 2 小时更新一次，不用注册、不用手动找。

- 分享站：https://ma-1003.github.io/pony-nodes/
- 仓库：https://github.com/ma-1003/pony-nodes

## 订阅链接（固定不变，内容自动换）

GitHub Raw：

- 通用订阅（小火箭 / v2rayN / v2rayNG）：`https://raw.githubusercontent.com/ma-1003/pony-nodes/main/dist/sub_base64.txt`
- 原始链接列表：`https://raw.githubusercontent.com/ma-1003/pony-nodes/main/dist/sub.txt`
- Clash / Mihomo：`https://raw.githubusercontent.com/ma-1003/pony-nodes/main/dist/clash.yaml`
- sing-box：`https://raw.githubusercontent.com/ma-1003/pony-nodes/main/dist/singbox.json`

jsDelivr CDN（国内更稳）：

- `https://cdn.jsdelivr.net/gh/ma-1003/pony-nodes@main/dist/sub_base64.txt`
- `https://cdn.jsdelivr.net/gh/ma-1003/pony-nodes@main/dist/sub.txt`
- `https://cdn.jsdelivr.net/gh/ma-1003/pony-nodes@main/dist/clash.yaml`
- `https://cdn.jsdelivr.net/gh/ma-1003/pony-nodes@main/dist/singbox.json`

## 打野来源（只用公开源，不爬登录站）

- 实测型聚合源：radarhub、Au1rxx（stable / all-verified）、0xRadikal verified、morpheusadam best
- 高频小源：FreeHarbor（verified/best）、FlareFeed（fastest）、ermaozi、peasoft/NoMoreWalls、free-nodes/v2rayfree、haiwanai、ripaojiedian、Auto_proxy、SylphNet、MhdiTaheri、Nima-Monajjemy（含 nofolter）、proxy-pool、mfuu、WilliamStar007、beimi、ts-sf/fly、Ashkan-m、awesome-vpn、kooker、jagger235711、Eternal-Sub、v2raydog、alvin9999-sub、udptoos、SolVPN
- 大批量源：MatinGhanbari、Eleven1985、ALIILAPRO、fifthidea、SoliSpirit、Proxify、mheidari98、LalatinaHub/Mineral、Mahdi0024、OpenRay、Argh94、nyeinkokoaung404、barry-far、mahdibland、Barabama、free18、zhuhaiuk、Pawdroid、CNT-Cafe
- 每日站点：freeclashnode.com（按北京日期自动拼 `uploads/YYYY/MM/YYYYMMDD.yaml|txt`，取今天和昨天）
- Telegram 网页预览（免登录）：`proxygogogo`、`CNTCafe`、`dns68`、`v2ray_configs_pool`、`ssrsub`、`v2rayfree`、`nodeshare`、`freenodedaily`、`jichangcha`

每个源先取前 1500 条去重，再按“历史命中率 + 轮询”挑出 1 万条做 TCP 预检，避免大源把候选池占满。
每次运行会把各源的实测通过率写进 `data/state.json`，下次优先测命中率高的源。

## 测活流程（全部真连，不再有假阳性）

脚本使用真实客户端内核 **sing-box** 做端到端验证，不再手写协议探针：

1. **TCP 预检**：1 万候选并发建连，过滤死 IP。
2. **Stage 1**：每个节点一个本地 SOCKS 端口，经节点请求 `http://cp.cloudflare.com/generate_204`，必须返回 `204`（nginx 兜底页 200/301 一律不算）。
3. **Stage 2**：换一个全新 sing-box 进程，再请求 `http://www.gstatic.com/generate_204`，必须 `204`。
4. **Stage 3**：curl 走节点请求 `https://www.gstatic.com/generate_204` 必须 `204`（真 HTTPS）；同时用 Cloudflare trace 取真实出口国家/IP，测 300KB 下载速度。出口在 CN 的节点直接丢弃。
5. **Stage 4 中国可达性**：用 [Globalping](https://globalping.io) 的国内探测点（北京/上海/杭州/深圳等）对节点 `host:port` 做 TCP 可达性检测，国内连不上的直接丢弃；Cloudflare anycast IP 不做自动放行（实测 TCP 能连但 TLS/WS 常被重置），标记为未知并排在实测可达节点之后；workers.dev / pages.dev 域名仍会实测。可用 `GLOBALPING_TOKEN` secret 提高配额（免费匿名约 250 次/小时）。
6. **稳定性排序**：`data/state.json` 记录每个节点连续通过次数，连续多轮通过的节点排前面，其次看速度、延迟。
7. **输出控制**：最多发布 80 个节点（每个国家最多 30、同一后端最多 3）；只要国内已验证节点 ≥15 个，就只发布这些节点，不拿未验证节点凑数；若本轮 0 个通过，不覆盖 `dist/`（绝不发布未测节点）。
   - Globalping 测出被墙的 `host:port` 会记入 `data/state.json` 的 `blocked_targets`，12 小时内不再重复消耗配额。

支持协议：VMess（tcp/ws/grpc/httpupgrade）、VLESS（tcp/ws/grpc/httpupgrade，含 TLS / REALITY / Vision）、Trojan、Shadowsocks（含 2022）、Hysteria2、TUIC、AnyTLS。

## 测活说明

- 节点池规模约 1.5–2 万，实际每轮全流程约 5–8 分钟。
- GitHub Actions 每 2 小时跑一次（cron 可能有延迟）。
- 免费节点寿命通常只有几小时，建议客户端开启自动更新订阅（每 1–2 小时）。
- 如果某次运行 0 个节点通过，工作流会失败并保留上一版 `dist/`，不会输出空文件。

## 本地运行 / 自测

需要本机有 `sing-box`（[下载](https://github.com/SagerNet/sing-box/releases)），并设置 `SINGBOX_BIN`：

```bash
pip install pyyaml
# Linux/macOS
export SINGBOX_BIN=/path/to/sing-box
# Windows PowerShell
# $env:SINGBOX_BIN="D:\path\sing-box.exe"

# 完整跑一轮（从本地网络测，适合国内用户直接验证）
python3 scripts/aggregate.py

# 只验证一个订阅文件，不写 dist
python3 scripts/aggregate.py --verify-file dist/sub.txt

# 跳过 Globalping 中国可达性阶段
python3 scripts/aggregate.py --no-china

# 跑单元测试
python3 -m unittest discover -s tests -v
```

可选环境变量：`GLOBALPING_TOKEN`（提高 Globalping 配额）、`GLOBALPING_MAX`（单轮最多测量数，默认 600）、`GLOBALPING_PROBES`（每个目标使用的国内探测点数，默认 1；每多 1 个探测点就多消耗 1 次配额）。

Globalping 配额规则：匿名 250 次/小时，免费 Token 500 次/小时；一次测量里每个 probe 算 1 次。脚本默认每个目标只用 1 个国内 probe，因此匿名每轮可测约 250 个目标、加 Token 约 500 个目标。

提高国内验证覆盖率（推荐）：到 https://dash.globalping.io/tokens 免费注册并创建 Token，然后在仓库
`Settings → Secrets and variables → Actions` 添加 `GLOBALPING_TOKEN`。不加密时匿名配额 250 次/小时，
GitHub Actions 共享出口 IP 常常只够测 100 多个目标；加 Token 后可提高到约 500 个目标/轮。

## 免责

免费节点仅供临时测试、学习交流，速度慢、随时失效，节点运营者能看到你的流量。**勿用于登录网银、重要账号或支付**。请遵守当地法律法规。
