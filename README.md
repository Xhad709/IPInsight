# IPInsight

IPInsight 是 Quantumult X 和 Loon 的交互式出口 IP 查询脚本，显示出口一致性、代理识别和 Scamalytics 欺诈风险评分及独立网络安全信号。

当前正式版为 2.1.0，默认显示精简报告。

## 在 Loon 中配置

在「插件」中添加 [IPInsight.plugin](https://raw.githubusercontent.com/Xhad709/IPInsight/main/IPInsight.plugin) 并启用。启动 Loon 后，从要检测的节点菜单手动运行 **IPInsight**。插件已引用 [Loon 脚本](https://raw.githubusercontent.com/Xhad709/IPInsight/main/IPInsight.loon.js)，无需另加脚本或开启 MITM。

Loon 版基于 2.1.0，沿用相同的查询服务、直连比对和评分逻辑。出口历史保存在 Loon 本机存储中，与 Quantumult X 分开统计。

## 在 Quantumult X 中配置

在现有配置的 `[task_local]` 下用这一行替换本地的 `IPInsight.js` 任务。若配置尚无该分节，可一并添加下方标题。

```ini
[task_local]
event-interaction https://raw.githubusercontent.com/Xhad709/IPInsight/main/IPInsight.js, tag=IPInsight, img-url=checkmark.shield.system, enabled=true
```

启动 Quantumult X 隧道后，从要检测的节点菜单运行 IPInsight。后续版本沿用同一脚本路径，更新后可在 Quantumult X 刷新脚本缓存。

## Google 地区

精简和详细报告均显示「Google 地区」。取得出口 IPv4 后，脚本通过所选节点并行请求一次 [Google 服务条款](https://policies.google.com/terms?hl=en)，读取页面的 Country version。此结果仅代表该次访问所见的地区版本，可能与 IP 数据库、账号地区或其他 Google 服务不同。查询失败时显示原因，不影响风险评分和出口历史。

## 查询与隐私

两个版本都会向第三方查询服务发送出口 IPv4。默认启用直连比对，会直连 ipify 获取 IPv4，必要时改用 icanhazip。公开版本的 GreyNoise 和 ip-api Pro 密钥字段为空。

## 检测与评分

- Scamalytics 是唯一展示的数值评分：0–19 低风险、20–59 中风险、60–100 高风险。运营商评分只代表运营商层面的风险，不作为具体 IP 风险结论。
- IPPure、proxycheck、IPinfo、RDAP、Shodan、GreyNoise 等原有查询保留，用于网络属性、代理识别及异常记录等独立检测。
- 有有效风险检测结果且未命中异常时显示“未发现明显风险”。部分查询失败不会单独触发警告。全部风险检测失败时提示重试。结果仅供筛选参考，无法预测账号状态。
- 每次取得出口 IPv4 后，IPInsight 会通过当前应用发送一条通知。点通知可手动打开本次报告对应的 IPQS 页面，脚本不会自动访问 IPQS。无需再运行独立的 `IPQS.js`。若没看到横幅，请查看通知中心，并确认已允许当前应用发送通知。

## 出口稳定性

按节点名称在本地统计近 30 天的有效检测次数和不同 IPv4 数，最多保留最近 300 条。每次手动运行最多计入一次。至少两个来源确认同一出口，且启用直连比对时确认出口与直连不同，才计入历史。

Quantumult X 正式版沿用 Beta 的本地记录。同名节点共用统计，改名后单独计数。换 IP 本身不触发风险告警。

参见 [Quantumult X 示例配置](https://github.com/crossutility/Quantumult-X/blob/master/sample.conf)和[版本记录](CHANGELOG.md)。
