# pony-nodes 🐴 免费节点打野分享站

自动聚合公开免费节点，每 6 小时更新一次，不用注册、不用手动找。

- 分享站：https://ma-1003.github.io/pony-nodes/ （计划绑定 nodes.littlepony.tech）
- 仓库：https://github.com/ma-1003/pony-nodes

## 订阅链接（固定不变，内容每天自动换）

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

## 上游来源（只用公开聚合源，不爬登录站）

- free18/v2ray
- zhuhaiuk/free-nodes（每小时更新）
- morpheusadam/v2ray-config（best.txt，实测评分）
- Pawdroid/Free-servers
- CNT-Cafe/Public-Configs（每天 6 次实测）
- clashfreenode.com（日期文件，仅备用）

流程：拉取 → base64 解码 → 提取 vmess/vless/trojan/ss 等链接 → 按协议+host+port+用户标识去重 → TCP 测活 → 生成 Clash / sing-box / 通用订阅。

## 测活说明

脚本在 GitHub Actions 里跑 TCP 测活（并发 50，超时 3 秒）。如果某次通过率 <5%，判定为当前环境出站受限，保留全部去重后节点并在 `dist/stats.json` 里标记 `tested=false, reason=env_blocked`，不会输出空文件。

## 免责

免费节点仅供临时测试、学习交流，速度慢、随时失效，节点运营者能看到你的流量。**勿用于登录网银、重要账号或支付**。请遵守当地法律法规。

## 本地运行

```bash
python3 scripts/aggregate.py
# 输出到 dist/sub.txt dist/sub_base64.txt dist/clash.yaml dist/singbox.json dist/stats.json
```
