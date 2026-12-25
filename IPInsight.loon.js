// Loon · 节点 IP 检测 · 基于 IPInsight 2.1.0
// 订阅 https://raw.githubusercontent.com/Xhad709/IPInsight/main/IPInsight.plugin
// 从目标节点菜单运行。默认直连比对 IPv4，检测结果按节点名称保存在本机。
// 将 detailed 改为 true 可恢复完整报告。
const config = { detailed: false, directCheck: true, queryPolicy: '', timeoutMs: 6000, greyNoiseKey: '', ipApiProKey: '' };
const colors = {red:'#ac2424', amber:'#965307', green:'#166534', blue:'#334e70', gray:'#535d6a'};
const enc = encodeURIComponent;
const esc = s => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const v4 = s => typeof s === 'string' && /^(\d{1,3}\.){3}\d{1,3}$/.test(s) && s.split('.').every(x => +x < 256 && String(+x) === x);
const score = x => typeof x === 'number' && Number.isInteger(x) && x >= 0 && x <= 100;
const missing = why => ({data:{}, why});
async function get(url, policy, options = {}) {
  try {
    const {status, body} = await new Promise((resolve, reject) => {
      $httpClient.get({
        url, node:policy, timeout:config.timeoutMs, headers:options.headers || {}, 'auto-cookie':false
      }, (error, response, data) => {
        if (error || !response) return reject(error || new Error('无响应'));
        resolve({status:response.status, body:String(data || '')});
      });
    });
    if (/cf-chl-|<title>\s*Just a moment|<title>[^<]*captcha/i.test(body)) return missing('遇到验证码');
    if (status !== 200) return missing(({401:'需要密钥',403:'访问受限',404:'无收录',429:'查询限额'})[status] || '接口异常');
    if (options.html) return {data:body};
    try { const data = JSON.parse(body); return data && typeof data === 'object' ? {data} : missing('响应异常'); }
    catch (_) { return missing('响应格式变更'); }
  } catch (err) { return missing(/timeout|timed out|超时/i.test(String(err && (err.error || err.message || err))) ? '请求超时' : '连接失败'); }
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
// IPQS 仅提供手动查询链接，不自动请求或参与判定。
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
  const url = v4(ip) ? 'https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test/lookup/'+ip : '';
  const address = url ? '<a href="'+url+'">'+ip+'</a>' : '';
  const htmlMessage = '<html><body style="font:13px -apple-system,sans-serif"><b style="font-size:17px">'+esc(name)+'</b><br>'+
    '<small>'+[address,esc(place)].filter(Boolean).join('　·　')+'</small><br>'+
    '<b style="color:'+colors[tone]+';font-size:16px">'+esc(headline)+'</b>'+
    '<table width="100%" cellpadding="3" cellspacing="0">'+primary.map(row).join('')+section('出口历史 · 近 30 天',history)+section('历史信誉 · proxycheck',reputationRows)+section('补充记录',detail)+'</table></body></html>';
  return {htmlMessage, url, ip};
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
  const key = 'IPInsight.history.v1.' + enc(node);
  const now = Date.now();
  let samples;
  try {
    const raw = $persistentStore.read(key);
    const saved = raw == null || raw === '' ? [] : JSON.parse(raw);
    if (!Array.isArray(saved) || !saved.every(r=>Array.isArray(r) && r.length===4 &&
      Number.isFinite(r[0]) && v4(r[1]) && typeof r[2]==='string' && typeof r[3]==='string')) throw Error();
    samples = saved.filter(r=>r[0]>now-30*DAY && r[0]<=now);
  } catch (_) { return [['出口稳定性','无法读取历史记录','amber']]; }
  const unique = items=>new Set(items.map(r=>r[1])).size;
  function stability(items, note) {
    const count = items.length;
    const label = (count>=300?'最近 ':'检测 ')+count+' 次 · '+unique(items)+' 个不同 IP';
    return ['出口稳定性',label,'blue',note];
  }
  if (skip) return [stability(samples,'本次不记录')];
  const previous = samples;
  samples = samples.concat([[now,ip,country,asn]]).slice(-300);
  try {
    const data = JSON.stringify(samples);
    if ($persistentStore.write(data,key)===false || $persistentStore.read(key)!==data) throw Error();
  } catch (_) { return [stability(previous,'这次记录没存上')]; }
  const rows = [stability(samples)];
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
  rows.push(['出口变化',state,cc.n||net.n?'amber':'blue','跨 '+span+' 天'],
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

// 仅显示所选节点访问 Google 条款页时取得的地区，不参与 IP 归属、历史或评分。
function googleRegionRow(result) {
  if (result.why) return ['Google 地区',result.why,'gray'];
  const names = {"China":"中国大陆","Mainland China":"中国大陆","China mainland":"中国大陆","Hong Kong":"香港","Hong Kong SAR China":"香港","Taiwan":"台湾","Macao":"澳门","Macau":"澳门","Japan":"日本","Singapore":"新加坡","United States":"美国","United Kingdom":"英国","South Korea":"韩国","Canada":"加拿大","Australia":"澳大利亚","Germany":"德国","France":"法国","India":"印度","Netherlands":"荷兰","Malaysia":"马来西亚","Thailand":"泰国","Philippines":"菲律宾","Indonesia":"印度尼西亚","Vietnam":"越南"};
  function plain(html) {
    return html.replace(/<(script|style|noscript)\b[^>]*>[\s\S]*?<\/\1>/gi," ")
      .replace(/<!--[\s\S]*?-->/g," ").replace(/<[^>]+>/g," ")
      .replace(/&(?:nbsp|#160|#xA0);/gi," ").replace(/&amp;/g,"&")
      .replace(/&#39;|&apos;/g,"'").replace(/[\u200b-\u200f\ufeff]/g,"")
      .replace(/\s+/g," ").trim();
  }
  function parse(html) {
    const m = plain(html).match(/\bCountry version\s*:\s*(.{1,75}?)\s+What[’']s covered in these terms/i);
    const value = m ? plain(m[1]) : "";
    if (!/^[A-Za-zÀ-ž][A-Za-zÀ-ž &(),.'’\-]{1,74}$/.test(value)) return "未读到地区";
    return names[value] ? names[value]+" · "+value : value;
  }
  const region = parse(result.data);
  return ['Google 地区',region,region==='未读到地区'?'gray':'blue'];
}
async function main() {
  const params = typeof $environment !== 'undefined' && $environment && $environment.params || {};
  const node = (params.nodeInfo && params.nodeInfo.name) || params.node;
  if (typeof node !== 'string' || !node.trim()) return report('请选择节点','','','从节点菜单运行检测','blue',[],[]);
  const echo = 'https://api.ipify.org?format=json';
  let [first, second, direct, pure] = await Promise.all([
    get(echo,node),get('https://ipv4.icanhazip.com/',node,{html:true}),
    config.directCheck ? get(echo,'DIRECT') : missing('未启用'),get('https://my.ippure.com/v1/info',node)
  ]);
  const observations = [['ipify',first.data.ip],['icanhazip',typeof second.data==='string' ? second.data.trim() : ''],['IPPure',pure.data.ip]].filter(x=>v4(x[1]));
  const exits = [...new Set(observations.map(x=>x[1]))];
  if (!exits.length && !config.detailed) return report(node,'','','没查到 IP，请检查连接后重试','amber',[],[]);
  if (!exits.length) return report(node,'','','未取得 IPv4 出口','amber',[['ipify',first.why || '无 IPv4'],['icanhazip',second.why || '无 IPv4'],['IPPure',pure.why || '无 IPv4']],[]);
  const ip = v4(pure.data.ip) ? pure.data.ip : exits[0], p = pure.data.ip===ip ? pure.data : {};
  const route = config.queryPolicy.trim() || node;
  const [rd, info, proxy, sc, sh, gn, pa, dns, google, backup] = await Promise.all([
    get('https://rdap.org/ip/'+ip,route), get('https://ipinfo.io/'+ip+'/json',route),
    get('https://proxycheck.io/v3/'+ip,route),get('https://scamalytics.com/ip/'+ip,route,{html:true}),
    get('https://internetdb.shodan.io/'+ip,route),get('https://api.greynoise.io/v3/community/'+ip,route,{headers:config.greyNoiseKey?{key:config.greyNoiseKey}:{}}),
    config.ipApiProKey ? get('https://pro.ip-api.com/json/'+ip+'?fields=status,query,as,hosting,proxy&key='+enc(config.ipApiProKey),route) : missing('未配密钥'),
    get('https://dns.google/resolve?type=PTR&name='+ip.split('.').reverse().join('.')+'.in-addr.arpa',route),
    get('https://policies.google.com/terms?hl=en',node,{html:true,headers:{'Accept-Language':'en','Cache-Control':'no-cache'}}),
    config.directCheck && !v4(direct.data.ip) ? get('https://ipv4.icanhazip.com/','DIRECT',{html:true}) : missing('')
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
  const clear = !hits.length && det.anonymous!==true && negatives.length>0;
  const compared = v4(direct.data.ip), same = compared && exits.includes(direct.data.ip);
  const rep = reputation(entry,proxy.why);
  const consistent = exits.length===1 && observations.length>=2;
  const primary = [['线路类型',line,'blue',p.isBroadcast===true?'广播 IP':p.isBroadcast===false?'原生 IP':'']];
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
  const location = entry.location || {};
  const countries = [...new Set([i.country,p.countryCode,location.country_code].filter(x=>typeof x==='string' && /^[a-z]{2}$/i.test(x)).map(x=>x.toUpperCase()))];
  const country = countries.length===1 ? countries[0] : '';
  const skip = same?'与直连相同':!consistent?'出口未确认':config.directCheck && !compared?'直连比对失败':'';
  const history = historyRows(node,ip,country,asn?asn[0].toUpperCase():'',skip);
  const stabilityRow = history.shift();
  const googleRow = googleRegionRow(google);
  primary.splice(1,0,googleRow,stabilityRow);
  if (countries.length>1) primary.push(['地区数据',countries.join(' / '),'amber','来源不一致']);
  const place = countries.length>1?'地区待确认':[country,i.city || p.city || location.city_name].filter(Boolean).join(' · ');
  // 判定只看有效信号。定位、端口、出口回显等元数据不能单独算作风险检测。
  const checked = !!scamRisk || scam.data.checked || rep.total!==null ||
    [det.proxy,det.vpn,det.tor,det.compromised,det.scraper,det.anonymous,a.proxy,g.noise]
      .some(x=>typeof x==='boolean') || Array.isArray(s.tags);
  const alerts = [];
  if (det.compromised===true) alerts.push('有设备被入侵的记录');
  if (scam.data.listed) alerts.push('IP 在黑名单中');
  if (risk && risk.level===2) alerts.push('IP 欺诈风险高');
  const severe = alerts.length>0;
  if (same) alerts.push('检测到了你的直连 IP，请检查分流');
  if (exits.length>1) alerts.push('同时出现 '+exits.length+' 个 IP，只评估了上方地址');
  if (hits.length) alerts.push(scam.data.residentialProxy?'被识别为住宅代理':'被识别为代理或 VPN');
  if (risk && risk.level===1) alerts.push('IP 欺诈风险中等');
  if (rep.total>0) alerts.push('这个 IP 有 '+rep.total+' 次历史攻击记录');
  if (g.noise===true) alerts.push('近期有网络扫描记录');
  if (det.scraper===true) alerts.push('有自动抓取网页的记录');
  if (det.anonymous===true && !hits.length) alerts.push('被标记为匿名网络');
  const headline = alerts[0] || (checked?'未发现明显风险':'风险检测失败，请重试');
  const tone = severe?'red':alerts.length?'amber':checked?'green':'gray';
  if (!config.detailed) {
    const connection = {'住宅 IP':'住宅网络','托管网络':'机房网络','移动网络':'移动网络',
      '住宅与托管标记并存':'各网站判断不一致','非住宅 IP':'非家庭宽带'}[line];
    const rows = [googleRow];
    if (connection) rows.push(['线路',connection,'blue']);
    if (risk) rows.push(['欺诈评分',v+'/100',risk.color]);
    if (clear) rows.push(['代理识别','未发现','blue']);
    rows.push(stabilityRow);
    if (alerts.length>1) rows.push(['另需留意',alerts.slice(1).join('。'),'amber']);
    return report(node,ip,place,headline,tone,rows,[]);
  }
  return report(node,ip,place,headline,tone,primary,detail,history,rep.rows);
}
main().then(({htmlMessage,url,ip})=>{
  // 仅点击通知时打开本次报告对应的 IPQS 页面。通知不可用时仍显示报告。
  if (url && typeof $notification!=='undefined') {
    try {
      $notification.post('IPInsight · IPQS 复核', '', '点此查询出口 IP 尾号 '+ip.split('.').slice(-2).join('.'), {openUrl:url});
    } catch (_) { /* 通知不影响检测结果 */ }
  }
  $done({title:'IPInsight',htmlMessage});
}).catch(err=>{
  let message = String(err && err.message || '未知错误').replace(/https?:\/\/\S+/gi,'[请求地址]');
  for (const key of [config.greyNoiseKey,config.ipApiProKey]) if (key) message=message.split(key).join('[密钥]');
  message=message.slice(0,100);
  console.log('IPInsight: '+message);
  $done({title:'IPInsight',htmlMessage:'报告生成失败 · '+esc(message)});
});
