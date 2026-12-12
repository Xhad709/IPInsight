// Quantumult X · 节点 IP 检测 · 2.0.0-beta.2
// [task_local]
// event-interaction IPInsight-beta.js, tag=IPInsight Beta, img-url=checkmark.shield.system, enabled=true
// 可选项仅保存在本机。直连比对会向 api.ipify.org 发起一次 direct 请求。
// 将 detailed 改为 true 可恢复完整报告。
const config = { detailed: false, directCheck: true, queryPolicy: '', timeoutMs: 6000, greyNoiseKey: '', ipApiProKey: '' };
const colors = {red:'#ac2424', amber:'#965307', green:'#166534', blue:'#334e70', gray:'#535d6a'};
const enc = encodeURIComponent;
const esc = s => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const v4 = s => typeof s === 'string' && /^(\d{1,3}\.){3}\d{1,3}$/.test(s) && s.split('.').every(x => +x < 256 && String(+x) === x);
const score = x => typeof x === 'number' && Number.isInteger(x) && x >= 0 && x <= 100;
const missing = why => ({data:{}, why});
async function get(url, policy, options = {}) {
  let timer;
  try {
    const req = $task.fetch({url, method:'GET', opts:{policy}, headers:options.headers || {}});
    const deadline = new Promise((_, reject) => { timer = setTimeout(()=>reject(new Error('timeout')), config.timeoutMs); });
    const r = await Promise.race([req,deadline]);
    const body = String(r.body || '');
    if (/cf-chl-|<title>\s*Just a moment|<title>[^<]*captcha/i.test(body)) return missing('遇到验证码');
    if (r.statusCode !== 200) return missing(({401:'需要密钥',403:'访问受限',404:'无收录',429:'查询限额'})[r.statusCode] || '接口异常');
    if (options.html) return {data:body};
    try { const data = JSON.parse(body); return data && typeof data === 'object' ? {data} : missing('响应异常'); }
    catch (_) { return missing('响应格式变更'); }
  } catch (err) { return missing(/timeout|timed out|超时/i.test(String(err && (err.error || err.message || err))) ? '请求超时' : '连接失败'); } finally { if (timer !== undefined && typeof clearTimeout==='function') clearTimeout(timer); }
}
function scamResult(r, ip) {
  if (r.why) return r;
  const s = r.data.replace(/<[^>]+>/g,' ').replace(/&nbsp;/gi,' ').replace(/\s+/g,' ');
  if (!(s.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g)||[]).includes(ip) || !/Fraud Score/i.test(s)) return missing('页面格式变更');
  const m = s.match(/Fraud Score\s*:\s*(\d{1,3})\b/i);
  const flag = label => {
    const match = s.match(new RegExp('\\b'+label+'\\s*[:|]?\\s*(Yes|No)\\b','i'));
    return match ? match[1].toLowerCase()==='yes' : null;
  };
  const proxyFlags = ['Residential Proxy','Anonymizing VPN','Tor Exit Node','Public Proxy','Web Proxy'].map(flag);
  const lists = ['Firehol','IP2ProxyLite','IPsum','Spamhaus','X4Bnet Spambot'].filter(label=>flag(label)===true);
  const residentialRow = (r.data.match(/<tr\b[^>]*>[\s\S]*?<\/tr>/gi)||[]).map(row=>row.replace(/<[^>]+>/g,' ').replace(/\s+/g,' ').trim()).find(row=>/^Residential Proxy\s*:?\s*Yes\b/i.test(row));
  const proxyDetail = residentialRow ? residentialRow.replace(/^Residential Proxy\s*:?\s*Yes\b/i,'').trim().slice(0,70) : '';
  const listed = lists.length>0 || /(?:&quot;|")is_blacklisted_external(?:&quot;|")\s*:\s*true\b/i.test(s);
  return {data:{value:m && score(+m[1]) ? +m[1] : null, isp:/no visibility into the web traffic directly|based on the overall risk from/i.test(s),
    proxyDetail, residentialProxy:proxyFlags[0]===true, proxy:proxyFlags.includes(true), checked:proxyFlags.every(x=>x!==null),
    server:flag('Server')===true || flag('Datacenter')===true, listed, lists}};

}
function rdapText(r) {
  const n = r.data, label = n.name || n.handle;
  if (!label) return r.why || '缺少登记信息';
  const kind = String(n.type || '');
  if (/direct assignment/i.test(kind)) return label + ' · 直接登记给使用方';
  if (/reassign|realloc/i.test(kind)) return label + ' · 下级分配';
  const registryTypes = {'ALLOCATED PORTABLE':'可携分配','ALLOCATED NON-PORTABLE':'不可携分配','ASSIGNED PORTABLE':'可携指派','ASSIGNED NON-PORTABLE':'不可携指派','ASSIGNED PA':'运营商聚合地址','ASSIGNED PI':'独立地址'};
  if (registryTypes[kind.toUpperCase()]) return label+' · '+registryTypes[kind.toUpperCase()];
  if (/^assigned/i.test(kind)) return label + ' · 已登记指派';
  if (/direct allocation/i.test(kind)) return label + ' · 直接分配';
  return label + ' · ' + (kind || '登记网段');
}
function report(name, ip, place, headline, tone, primary, detail, history=[], reputationRows=[]) {
  function row([label, value, color, note]) {
    const fg = colors[color || 'gray'];
    const sourceNote = label==='代理识别' && note;
    const sourceNames = sourceNote ? note.split('、') : [];
    const sourceHtml = sourceNames.map(esc).join('&nbsp;·&nbsp;');
    return '<tr><td width="33%" valign="top"><b>'+esc(label)+'</b></td>'+
      '<td width="67%" valign="top"><b style="color:'+fg+'">'+esc(value)+'</b>'+
      (sourceNote ? '<br><small style="font-size:11px;'+(sourceNames.length<=2?'white-space:nowrap;':'')+'">'+sourceHtml+'</small>' : note ? ' <small>· '+esc(note)+'</small>' : '')+'</td></tr>';
  }
  function section(label, rows) {
    return rows.length ? '<tr><td colspan="2"><hr style="border:0;border-top:1px solid #9aa4af"><b>'+esc(label)+'</b></td></tr>'+rows.map(row).join('') : '';
  }
  return '<html><body style="font:13px -apple-system,sans-serif"><b style="font-size:17px">'+esc(name)+'</b><br>'+
    '<small>'+[ip,place].filter(Boolean).map(esc).join('　·　')+'</small><br>'+
    '<b style="color:'+colors[tone]+';font-size:16px">'+esc(headline)+'</b>'+
    '<table width="100%" cellpadding="3" cellspacing="0">'+primary.map(row).join('')+section('出口历史 · 近 30 天',history)+section('历史信誉 · proxycheck',reputationRows)+section('补充记录',detail)+'</table></body></html>';
}
// Scamalytics 单一评分：0–19 低、20–59 中、60–100 高（合并高及极高）。
// ISP 级评分仅作运营商背景参考，不推断具体 IP 风险。
function scamRating(value) {
  if (!score(value)) return null;
  const level = value >= 60 ? 2 : value >= 20 ? 1 : 0;
  return {level, text:['低风险','中风险','高风险'][level], color:['green','amber','red'][level]};
}
// 每次手动运行至多记录一条。按节点名称隔离，不保存直连比对地址或原始响应。
const DAY = 86400000;
function historyRows(node, ip, country, asn, skip) {
  if (skip) return [['出口历史','本次不计入','gray',skip]];
  const key = 'IPInsight.beta.history.v1.' + enc(node);
  const now = Date.now();
  let samples;
  try {
    const raw = $prefs.valueForKey(key);
    const saved = raw == null || raw === '' ? [] : JSON.parse(raw);
    if (!Array.isArray(saved) || !saved.every(r=>Array.isArray(r) && r.length===4 &&
      Number.isFinite(r[0]) && v4(r[1]) && typeof r[2]==='string' && typeof r[3]==='string')) throw Error();
    samples = saved.filter(r=>r[0]>now-30*DAY && r[0]<=now);
  } catch (_) { return [['出口历史','读取失败','amber','本次未写入']]; }
  samples.push([now,ip,country,asn]);
  const capped = samples.length>=300;
  samples = samples.slice(-300);
  const rows = [];
  try {
    const data = JSON.stringify(samples);
    if ($prefs.setValueForKey(data,key)===false || $prefs.valueForKey(key)!==data) throw Error();
  } catch (_) { rows.push(['本地存储','保存失败','amber','本次仅预览']); }
  const unique = items=>new Set(items.map(r=>r[1])).size;
  function changes(i) {
    const a = samples.map(r=>r[i]).filter(Boolean);
    const n = a.filter((v,k)=>k>0 && a[k-1]!==v).length;
    return {n, complete:a.length===samples.length, label:a.length<2?'待观察':n+' 次'+(a.length<samples.length?'（部分）':'')};
  }
  const cc = changes(2), net = changes(3);
  const span = Math.floor((now-samples[0][0])/DAY);
  const distinct = unique(samples);
  const state = cc.n?'跨地区变化':net.n?'跨 ASN 变化':distinct>1?
    (cc.complete && net.complete?'同网换 IP':'IP 有变化'):
    samples.length>=3 && span>=2?'观测期内未换 IP':'待观察';
  const recent = samples.filter(r=>r[0]>now-7*DAY);
  rows.push(['出口变化',state,cc.n||net.n?'amber':'blue',samples.length+' 次采样 · 跨 '+span+' 天'+(capped?' · 达上限':'')],
    ['不同 IPv4','7 天 '+unique(recent)+' 个 / 30 天 '+distinct+' 个','blue'],
    ['国家或地区',cc.label,cc.n?'amber':'gray'],['ASN 变化',net.label,net.n?'amber':'gray']);
  const prev = samples.slice(0,-1).reverse().find(r=>r[1]!==ip);
  if (prev) {
    const when = samples[samples.indexOf(prev)+1][0];
    rows.push(['上次观测换 IP',new Date(when).toISOString().slice(0,16).replace('T',' ')+' UTC','blue']);
  }
  return rows;
}
function reputation(entry, why) {
  const attacks = entry.attack_history, past = entry.detection_history || {}, det = entry.detections || {};
  const counts = attacks && typeof attacks==='object' && (!Array.isArray(attacks)||!attacks.length) ? Object.values(attacks) : null;
  const known = counts && counts.every(x=>Number.isSafeInteger(x) && x>=0);
  const total = known ? counts.reduce((a,b)=>a+b,0) : null;
  const rows = [['历史攻击',total===null?why||'无有效数据':total?total+' 次':'未见记录',total?'amber':'gray','proxycheck']];
  const date = x=>typeof x==='string' && /^\d{4}-\d{2}-\d{2}T/.test(x)?x.slice(0,10):'';
  if (past.delisted===true) rows.push(['历史标记','曾撤销标记','blue',date(past.delist_datetime)]);
  if (date(det.last_seen)) rows.push(['最近标记',date(det.last_seen),'blue',score(det.confidence)?'识别置信度 '+det.confidence+'/100':'']);
  const services = entry.operator && entry.operator.services;
  if (Array.isArray(services) && services.length) rows.push(['服务类型',services.slice(0,3).join(' · '),'blue']);
  return {rows,total};
}

async function main() {
  const node = $environment.params;
  if (typeof node !== 'string' || !node.trim()) return report('请选择节点','','','从节点菜单运行检测','blue',[],[]);
  const echo = 'https://api.ipify.org?format=json';
  let [first, second, direct, pure] = await Promise.all([
    get(echo,node),get('https://ipv4.icanhazip.com/',node,{html:true}),
    config.directCheck ? get(echo,'direct') : missing('未启用'),get('https://my.ippure.com/v1/info',node)
  ]);
  const observations = [['ipify',first.data.ip],['icanhazip',typeof second.data==='string' ? second.data.trim() : ''],['IPPure',pure.data.ip]].filter(x=>v4(x[1]));
  const exits = [...new Set(observations.map(x=>x[1]))];
  if (!exits.length && !config.detailed) return report(node,'','','没查到 IP，请检查连接后重试','amber',[],[]);
  if (!exits.length) return report(node,'','','未取得 IPv4 出口','amber',[['ipify',first.why || '无 IPv4'],['icanhazip',second.why || '无 IPv4'],['IPPure',pure.why || '无 IPv4']],[]);
  const ip = v4(pure.data.ip) ? pure.data.ip : exits[0], p = pure.data.ip===ip ? pure.data : {};
  const route = config.queryPolicy.trim() || node;
  const [rd, info, proxy, sc, sh, gn, pa, dns, backup] = await Promise.all([
    get('https://rdap.org/ip/'+ip,route), get('https://ipinfo.io/'+ip+'/json',route),
    get('https://proxycheck.io/v3/'+ip,route),get('https://scamalytics.com/ip/'+ip,route,{html:true}),
    get('https://internetdb.shodan.io/'+ip,route),get('https://api.greynoise.io/v3/community/'+ip,route,{headers:config.greyNoiseKey?{key:config.greyNoiseKey}:{}}),
    config.ipApiProKey ? get('https://pro.ip-api.com/json/'+ip+'?fields=status,query,as,hosting,proxy&key='+enc(config.ipApiProKey),route) : missing('未配密钥'),
    get('https://dns.google/resolve?type=PTR&name='+ip.split('.').reverse().join('.')+'.in-addr.arpa',route),
    config.directCheck && !v4(direct.data.ip) ? get('https://ipv4.icanhazip.com/','direct',{html:true}) : missing('')
  ]);
  if (typeof backup.data==='string' && v4(backup.data.trim())) direct = {data:{ip:backup.data.trim()}};
  const i = info.data.ip === ip ? info.data : {}, entry = proxy.data[ip] || {}, det = entry.detections || {};
  const a = pa.data.query === ip && pa.data.status==='success' ? pa.data : {};
  const g = gn.data.ip === ip ? gn.data : {}, s = sh.data.ip === ip ? sh.data : {};
  const scam = scamResult(sc,ip), v = scam.data.value;
  const network = entry.network || {};
  const rdHome = (rd.data.remarks || []).some(r=>/residential|家庭宽带/i.test((r.description || []).join(' ')));
  const ptrRecord = (dns.data.Answer || []).find(x=>x.type===12);
  const host = ptrRecord ? String(ptrRecord.data).replace(/\.$/,'') : i.hostname || network.hostname || '';
  const ptrHome = /(?:broadband|dynamic|dhcp|pppoe|cpe[-.]|dsl[-.])/i.test(host);
  const ptrDC = /(?:(?:^|[.-])(?:colo|datacenter|datacentre|vps|dedicated|cloud|server|host|ec2|compute|vultr|linode|digitalocean|hetzner|amazonaws|googleusercontent)(?:[.0-9-]|$))/i.test(host);
  const residential = p.isResidential, dc = det.hosting===true || a.hosting===true || scam.data.server===true;
  const line = dc && (residential===true || rdHome) ? '住宅与托管标记并存' : dc ? '托管网络' :
    /^(wireless|mobile|cellular)$/i.test(network.type) ? '移动网络' : residential===true || rdHome ? '住宅 IP' : residential===false ? '非住宅 IP' :
    ptrHome ? '宽带域名特征' : ptrDC ? '托管域名特征' : '无类型标签';
  const hits = [];
  if ([det.proxy,det.vpn,det.tor].includes(true)) hits.push('proxycheck');
  if (a.proxy===true) hits.push('ip-api');
  if ((s.tags || []).some(t=>/^(proxy|vpn|tor)$/i.test(t))) hits.push('Shodan');
  if (scam.data.proxy) hits.push('Scamalytics');
  const behavior = [det.compromised===true && '设备入侵标记',det.scraper===true && '爬虫标记',det.anonymous===true && '匿名出口标记'].filter(Boolean);
  const scamRisk = scamRating(v);
  const risk = scamRisk && !scam.data.isp ? scamRisk : null;
  const negatives = [];
  if (det.proxy===false && det.vpn===false && det.tor===false) negatives.push('proxycheck');
  if (scam.data.checked && !scam.data.proxy) negatives.push('Scamalytics');
  const clear = !hits.length && negatives.length>0;
  const compared = v4(direct.data.ip), same = compared && exits.includes(direct.data.ip);
  const rep = reputation(entry,proxy.why);
  const consistent = exits.length===1 && observations.length>=2;
  const reasons = [];
  if (!consistent) reasons.push('出口未确认');
  if (!risk) reasons.push(scam.data.isp?'仅运营商评分':'缺 IP 评分');
  if (!scam.data.checked || ![det.proxy,det.vpn,det.tor].every(x=>typeof x==='boolean')) reasons.push('代理数据不全');
  if (config.directCheck && !compared) reasons.push('直连比对失败');
  if (rep.total===null) reasons.push('缺历史数据');
  const primary = [['检测依据',reasons.length?'有限':'核心数据齐全','blue',reasons.join('、')],['线路类型',line,'blue',p.isBroadcast===true?'广播 IP':p.isBroadcast===false?'原生 IP':'']];
  if (exits.length>1) primary.unshift(['多个出口',exits.length+' 个 IPv4','amber','本报告评估 '+ip]);
  if (scam.data.proxyDetail) primary.push(['代理详情',scam.data.proxyDetail,'amber','Scamalytics']);
  if (behavior.length) primary.push(['行为标记',behavior.join(' · '),det.compromised?'red':'amber','proxycheck']);
  if (scam.data.listed) primary.push(['黑名单','已收录','red',scam.data.lists.join('、') || 'Scamalytics']);
  if (scamRisk) {
    primary.push([scam.data.isp?'运营商风险':'IP 欺诈风险',v+'/100 · '+scamRisk.text,scamRisk.color,'Scamalytics']);
  } else {
    primary.push(['欺诈风险',scam.why || '无有效评分','gray','Scamalytics']);
  }
  primary.push(['代理识别',hits.length?(scam.data.residentialProxy?'住宅代理':'已标记为代理'):clear?'未发现代理标记':'无判定结果',
    hits.length?'amber':clear?'green':'gray',hits.join('、') || negatives.join('、')]);
  primary.push(['出口一致性',exits.length>1?'多个 IPv4 出口':observations.length>=2?observations.length+' 处一致':'仅取得一处有效出口',exits.length>1?'amber':observations.length>=2?'green':'gray']);
  if (config.directCheck) primary.push(['IPv4 隐私',same?'与直连地址相同':compared?'与直连 IPv4 不同':direct.why || '直连查询失败',
    same?'red':compared?'green':'gray']);
  const asn = String(i.org || a.as || (entry.network || {}).asn || (p.asn?'AS'+p.asn:'')).match(/AS\d+/i);
  const rdName = rd.data.name || rd.data.handle;
  const detail = [['网络归属',[rdName,asn && asn[0]].filter(Boolean).join(' · ') || rd.why || '无登记名称','blue']];
  const allocation = rdapText(rd);
  const domain = ptrHome?'宽带域名':ptrDC?'托管域名':host;
  const allocationType = rdName && allocation.startsWith(rdName+' · ') ? allocation.slice(rdName.length+3) : '';
  detail.push(['网段分配',allocationType || rd.why || '无登记类型',allocationType?'blue':'gray']);
  detail.push(['PTR 特征',domain || dns.why || '未取得 PTR',domain?'blue':'gray']);
  if (![det.proxy,det.vpn,det.tor].includes(true) && !negatives.includes('proxycheck')) detail.push(['代理查询',proxy.why || '判定字段不完整','gray','proxycheck']);
  if (!scam.data.proxy && !scam.data.checked) detail.push(['代理查询',scam.why || '判定字段不完整','gray','Scamalytics']);
  const ports = s.ports;
  detail.push(['端口记录',Array.isArray(ports)?(ports.length?'曾见端口 '+ports.slice(0,4).join('、')+(ports.length>4?' 等 '+ports.length+' 个':''):'无端口记录'):sh.why==='无收录'?'无端口收录':sh.why || '无查询结果',
    Array.isArray(ports) ? (ports.length?'amber':'green') : sh.why==='无收录'?'green':'gray','Shodan']);
  detail.push(['扫描记录',g.noise===true?'有近期扫描记录':g.noise===false?'未见近期扫描':gn.why==='无收录'?'无扫描收录':gn.why || '无查询结果',
    g.noise===true?'amber':(g.noise===false || gn.why==='无收录')?'green':'gray',[({malicious:'恶意',benign:'良性'})[g.classification],g.riot===true?'已知公共服务':'','GreyNoise'].filter(Boolean).join(' · ')]);
  // 仅总结已获得的信号，不以运营商评分推断具体 IP 风险。
  let headline = '检测信息不足', tone = 'gray';
  if (!reasons.length && risk && risk.level===0 && clear) { headline='本次 IP 未见明显异常'; tone='green'; }
  if (scam.data.isp && scamRisk && scamRisk.level===0) headline='仅有运营商评分';
  if (rep.total>0) { headline='有历史攻击记录'; tone='amber'; }
  if (scamRisk && scam.data.isp && scamRisk.level>0) { headline='运营商风险偏高'; tone='amber'; }
  if (hits.length) { headline=scam.data.residentialProxy?'已识别住宅代理':'已识别代理'; tone='amber'; }
  if (same) { headline='出口与直连 IPv4 相同'; tone='amber'; }
  if (exits.length>1) { headline='多个 IPv4 出口'; tone='amber'; }
  if (g.noise===true || behavior.length) { headline='存在异常行为标记'; tone='amber'; }
  if (risk && risk.level===1) { headline='IP 欺诈风险中等'; tone='amber'; }
  if (risk && risk.level===2) { headline='IP 欺诈风险较高'; tone='red'; }
  if (det.compromised===true || scam.data.listed) { headline=det.compromised?'存在设备入侵标记':'命中外部黑名单'; tone='red'; }
  const location = entry.location || {};
  const countries = [...new Set([i.country,p.countryCode,location.country_code].filter(x=>typeof x==='string' && /^[a-z]{2}$/i.test(x)).map(x=>x.toUpperCase()))];
  const country = countries.length===1 ? countries[0] : '';
  const skip = same?'与直连相同':!consistent?'出口未确认':config.directCheck && !compared?'直连比对失败':'';
  const history = historyRows(node,ip,country,asn?asn[0].toUpperCase():'',skip);
  const change = history.shift();
  primary.splice(1,0,change);
  if (tone==='green' && change[2]==='amber') {
    headline=change[0]==='出口变化'?'近 30 天有'+change[1]:'出口历史不可用';
    tone='amber';
  }
  if (countries.length>1) {
    reasons.push('地区来源冲突');
    primary[primary.findIndex(row=>row[0]==='检测依据')]=['检测依据','有限','blue',reasons.join('、')];
    primary.push(['地区数据',countries.join(' / '),'amber','来源不一致']);
    if (tone==='green') { headline='地区数据不一致'; tone='amber'; }
  }
  const place = countries.length>1?'地区待确认':[country,i.city || p.city || location.city_name].filter(Boolean).join(' · ');
  if (!config.detailed) {
    const alerts = [];
    if (det.compromised) alerts.push('有设备被入侵的记录');
    if (scam.data.listed) alerts.push('IP 在黑名单中');
    if (risk && risk.level>0) alerts.push('IP 欺诈风险'+(risk.level===2?'高':'中等'));
    if (same) alerts.push('检测到了你的直连 IP，请检查分流');
    if (exits.length>1) alerts.push('同时出现 '+exits.length+' 个 IP，只评估了上方地址');
    if (countries.length>1) alerts.push('不同网站查到的地区不一致');
    if (hits.length) alerts.push(scam.data.residentialProxy?'被识别为住宅代理':'被识别为代理或 VPN');
    if (rep.total>0) alerts.push('这个 IP 有 '+rep.total+' 次历史攻击记录');
    if (g.noise===true) alerts.push('近期有网络扫描记录');
    if (det.scraper) alerts.push('有自动抓取网页的记录');
    if (det.anonymous && !hits.length) alerts.push('被标记为匿名网络');
    if (scam.data.isp && scamRisk && scamRisk.level>0) alerts.push('运营商评分偏高，具体 IP 风险未知');

    const summary = {
      '跨地区变化':'国家或地区变过', '跨 ASN 变化':'所属网络变过',
      '同网换 IP':'换过 IP，地区和网络没变', 'IP 有变化':'换过 IP',
      '观测期内未换 IP':'多次检测都用同一 IP', '待观察':'记录还少，暂时看不出',
      '读取失败':'无法读取历史记录', '保存失败':'这次记录没存上',
      '本次不计入':'未确认出口，这次不记录'
    };
    const connection = {'住宅 IP':'住宅网络','托管网络':'机房网络','移动网络':'移动网络',
      '住宅与托管标记并存':'各网站判断不一致','非住宅 IP':'非家庭宽带'}[line];
    const rows = [];
    if (connection) rows.push(['线路',connection,'blue']);
    rows.push(['近 30 天',summary[change[1]] || change[1],change[2]]);
    const unavailable = !risk ? (scam.data.isp?'只有运营商评分，无法判断这个 IP':'没查到这个 IP 的评分'):
      !consistent?'只有一个网站查到 IP':config.directCheck&&!compared?'无法核对直连 IP':
      rep.total===null?'没查到历史数据':'代理检测不完整';
    if (!alerts.length && reasons.length) rows.push(['原因',unavailable,'gray']);
    if (alerts.length>1) rows.push(['另需留意',alerts.slice(1).join('。'),'amber']);
    const title = alerts[0] || (reasons.length?'暂时无法判断':'本次 IP 未见明显异常');
    return report(node,ip,place,title,alerts.length && tone!=='red'?'amber':tone,rows,[]);
  }
  return report(node,ip,place,headline,tone,primary,detail,history,rep.rows);
}
main().then(htmlMessage=>$done({title:'IPInsight Beta',htmlMessage})).catch(err=>{
  let message = String(err && err.message || '未知错误').replace(/https?:\/\/\S+/gi,'[请求地址]');
  for (const key of [config.greyNoiseKey,config.ipApiProKey]) if (key) message=message.split(key).join('[密钥]');
  message=message.slice(0,100);
  console.log('IPInsight: '+message);
  $done({title:'IPInsight Beta',htmlMessage:'报告生成失败 · '+esc(message)});
});
