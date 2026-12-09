# IPInsight

IPInsight 是 Quantumult X 的交互式出口 IP 查询脚本，显示出口一致性、代理识别和第三方 IP 信誉评分。

当前版本为 1.7.3。

## 在 Quantumult X 中配置

在现有配置的 `[task_local]` 下用这一行替换本地的 `IPInsight.js` 任务。若配置尚无该分节，可一并添加下方标题。

```ini
[task_local]
event-interaction https://raw.githubusercontent.com/Xhad709/IPInsight/main/IPInsight.js, tag=IPInsight, img-url=checkmark.shield.system, enabled=true
```

启动 Quantumult X 隧道后，从要检测的节点菜单运行 IPInsight。后续版本沿用同一脚本路径，更新后可在 Quantumult X 刷新脚本缓存。

脚本会向第三方查询服务发送出口 IPv4。默认启用直连比对，会直连 ipify 获取 IPv4，必要时改用 icanhazip。公开版本的 GreyNoise 和 ip-api Pro 密钥字段为空。

参见 [Quantumult X 示例配置](https://github.com/crossutility/Quantumult-X/blob/master/sample.conf)和[版本记录](CHANGELOG.md)。
