// IPInsight · IPQS 复核 1.0.0 · Quantumult X
// [task_local]
// event-interaction https://raw.githubusercontent.com/Xhad709/IPInsight/main/IPQS.js, tag=IPQS 复核, img-url=safari.system, enabled=true
// 仅读取同名节点近 5 分钟内最后一次有效记录。用户点击通知后才打开 IPQS。
function review() {
  const node = $environment.params;
  if (typeof node !== 'string' || !node.trim()) return '请从节点菜单运行。';
  const retry = '请先对这个节点运行 IPInsight，确认出口已记录，再于 5 分钟内复核。';
  let rows;
  try {
    rows = JSON.parse($prefs.valueForKey('IPInsight.beta.history.v1.' + encodeURIComponent(node)) || '[]');
  } catch (_) { return retry; }
  const last = Array.isArray(rows) && rows[rows.length-1];
  if (!Array.isArray(last) || !Number.isFinite(last[0])) return retry;
  const age = Date.now()-last[0], ip = last[1];
  if (age<0 || age>300000 || typeof ip!=='string' || !/^(\d{1,3}\.){3}\d{1,3}$/.test(ip) ||
      !ip.split('.').every(x=>+x<256 && String(+x)===x)) return retry;
  const url = 'https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test/lookup/'+ip;
  try {
    $notify('IPQS 复核', '', '点此查看上次记录的出口 IP', {'open-url':url});
  } catch (_) { return '通知不可用，请在 IPQS 手动查询 '+ip; }
  return '上次记录的出口为 '+ip+'（'+Math.floor(age/1000)+' 秒前）。核对后点 Quantumult X 通知打开 IPQS。若未看到横幅，请查看通知中心。';
}
$done({title:'IPQS 复核', message:review()});
