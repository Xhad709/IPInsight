// Quantumult X · 节点 IP 检测 · 1.7.3
// [task_local]
// event-interaction IPInsight.js, tag=IPInsight, img-url=checkmark.shield.system, enabled=true
// 可选项仅保存在本机。直连比对会向 api.ipify.org 发起一次 direct 请求。
const config = { directCheck: true, queryPolicy: '', timeoutMs: 6000, greyNoiseKey: '', ipApiProKey: '' };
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
function report(name, ip, place, headline, tone, primary, detail, reputationRows = []) {
  function row([label, value, color, note]) {
    const fg = colors[color || 'gray'];
    const sourceNote = label==='代理识别' && note;
    const sourceNames = sourceNote ? note.split('、') : [];
    const sourceHtml = sourceNames.map(esc).join('&nbsp;·&nbsp;');
    const scoreLabel = ['IPPure','proxycheck','Scamalytics'].includes(label);
    return '<tr><td width="33%" valign="top"'+(scoreLabel?' nowrap="nowrap" style="white-space:nowrap"':'')+'><b'+(scoreLabel?' style="font-size:12px;white-space:nowrap"':'')+'>'+esc(label)+'</b></td>'+
      '<td width="67%" valign="top"><b style="color:'+fg+'">'+esc(value)+'</b>'+
      (sourceNote ? '<br><small style="font-size:11px;'+(sourceNames.length<=2?'white-space:nowrap;':'')+'">'+sourceHtml+'</small>' : note ? ' <small>· '+esc(note)+'</small>' : '')+'</td></tr>';
  }
  function section(label, rows) {
    return rows.length ? '<tr><td colspan="2"><hr style="border:0;border-top:1px solid #9aa4af"><b>'+esc(label)+'</b></td></tr>'+rows.map(row).join('') : '';
  }
  return '<html><body style="font:13px -apple-system,sans-serif"><b style="font-size:17px">'+esc(name)+'</b><br>'+
    '<small>'+[ip,place].filter(Boolean).map(esc).join('　·　')+'</small><br>'+
    '<b style="color:'+colors[tone]+';font-size:16px">'+esc(headline)+'</b>'+
    '<table width="100%" cellpadding="3" cellspacing="0">'+primary.map(row).join('')+section('信誉评分',reputationRows)+section('补充记录',detail)+'</table></body></html>';
}
// 各来源独立分档：IPPure 为经验阈值，proxycheck 参考 V3 风险区间，Scamalytics 保留原分级。
const thresholds = {IPPure:[31,71],proxycheck:[26,76],Scamalytics:[20,60]};
function rating(provider, value) {
  const [medium, high] = thresholds[provider];
  const level = value >= high ? 2 : value >= medium ? 1 : 0;
  return {provider, value, level, text:['低风险','中风险','高风险'][level], color:['green','amber','red'][level], note:provider+' '+value+'/100'};
}
// 不对不同来源的原始分数取平均。保留单源高风险警告，低风险多数仅可缓和单源中风险。
function summarizeRatings(ratings) {
  const low = ratings.filter(x=>x.level===0), mid = ratings.filter(x=>x.level===1), high = ratings.filter(x=>x.level===2);
  const names = a=>a.map(x=>x.provider).join('、');
  if (!ratings.length) return {label:'无有效评分',level:null,color:'gray',note:''};
  if (high.length===1 && low.length && !mid.length) return {label:'评分分歧 · 单源高风险',level:1,color:'amber',note:'高风险来源：'+names(high)};
  if (high.length) return {label:ratings.length===1?'单源高风险评分':'高风险',level:2,color:'red',note:'高风险来源：'+names(high)};
  if (mid.length && low.length>mid.length) return {label:'低风险 · 单源中风险',level:0,color:'green',note:'中风险来源：'+names(mid)};
  if (mid.length) return {label:ratings.length===1?'单源中风险评分':low.length?'中风险 · 评分分歧':'中风险',level:1,color:'amber',note:'中风险来源：'+names(mid)};
  return {label:ratings.length===1?'单源低风险评分':'低风险',level:0,color:'green',note:''};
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
  const ratings = [];
  if (score(p.fraudScore)) ratings.push(rating('IPPure',p.fraudScore));
  if (score(det.risk)) ratings.push(rating('proxycheck',det.risk));
  if (score(v) && !scam.data.isp) ratings.push(rating('Scamalytics',v));
  const risk = summarizeRatings(ratings);
  const negatives = [];
  if (det.proxy===false && det.vpn===false && det.tor===false) negatives.push('proxycheck');
  if (scam.data.checked && !scam.data.proxy) negatives.push('Scamalytics');
  const clear = !hits.length && negatives.length>0;
  const compared = v4(direct.data.ip), same = compared && exits.includes(direct.data.ip);
  const primary = [['线路类型',line,'blue',p.isBroadcast===true?'广播 IP':p.isBroadcast===false?'原生 IP':'']];
  if (exits.length>1) primary.unshift(['多个出口',exits.length+' 个 IPv4','amber','本报告评估 '+ip]);
  if (scam.data.proxyDetail) primary.push(['代理详情',scam.data.proxyDetail,'amber','Scamalytics']);
  if (behavior.length) primary.push(['行为标记',behavior.join(' · '),det.compromised?'red':'amber','proxycheck']);
  if (scam.data.listed) primary.push(['黑名单','已收录','red',scam.data.lists.join('、') || 'Scamalytics']);
  primary.push(['IP 信誉',risk.label,risk.color,risk.note]);
  primary.push(['代理识别',hits.length?(scam.data.residentialProxy?'住宅代理':'已标记为代理'):clear?'未发现代理标记':'无判定结果',
    hits.length?'amber':clear?'green':'gray',hits.join('、') || negatives.join('、')]);
  primary.push(['出口一致性',exits.length>1?'多个 IPv4 出口':observations.length>=2?observations.length+' 处一致':'仅取得一处有效出口',exits.length>1?'amber':observations.length>=2?'green':'gray']);
  if (config.directCheck) primary.push(['IPv4 隐私',same?'与直连地址相同':compared?'未暴露直连地址':direct.why || '直连查询失败',
    same?'red':compared?'green':'gray']);
  const asn = String(i.org || a.as || (entry.network || {}).asn || (p.asn?'AS'+p.asn:'')).match(/AS\d+/i);
  const rdName = rd.data.name || rd.data.handle;
  const detail = [['网络归属',[rdName,asn && asn[0]].filter(Boolean).join(' · ') || rd.why || '无登记名称','blue']];
  const allocation = rdapText(rd);
  const domain = ptrHome?'宽带域名':ptrDC?'托管域名':host;
  const allocationType = rdName && allocation.startsWith(rdName+' · ') ? allocation.slice(rdName.length+3) : '';
  if (allocationType || domain) detail.push(['网段特征',[allocationType,domain].filter(Boolean).join(' · '),'blue']);
  const reputationRows = [];
  function addScore(provider, value, why, scope) {
    if (score(value)) {
      const item = rating(provider,value);
      reputationRows.push([provider,value+'/100 · '+item.text,item.color,scope || '']);
    } else reputationRows.push([provider,why || '无有效评分','gray',scope || '']);
  }
  addScore('IPPure',p.fraudScore,pure.why || '无匹配评分');
  addScore('proxycheck',det.risk,proxy.why || '无评分字段');
  addScore('Scamalytics',v,scam.why || '无评分',scam.data.isp ? '运营商风险' : '');
  if (![det.proxy,det.vpn,det.tor].includes(true) && !negatives.includes('proxycheck')) detail.push(['代理查询',proxy.why || '判定字段不完整','gray','proxycheck']);
  if (!scam.data.proxy && !scam.data.checked) detail.push(['代理查询',scam.why || '判定字段不完整','gray','Scamalytics']);
  const ports = s.ports;
  detail.push(['端口记录',Array.isArray(ports)?(ports.length?'曾见端口 '+ports.slice(0,4).join('、')+(ports.length>4?' 等 '+ports.length+' 个':''):'无端口记录'):sh.why==='无收录'?'无端口收录':sh.why || '无查询结果',
    Array.isArray(ports) ? (ports.length?'amber':'green') : sh.why==='无收录'?'green':'gray','Shodan']);
  detail.push(['扫描记录',g.noise===true?'有近期扫描记录':g.noise===false?'未见近期扫描':gn.why==='无收录'?'无扫描收录':gn.why || '无查询结果',
    g.noise===true?'amber':(g.noise===false || gn.why==='无收录')?'green':'gray',[({malicious:'恶意',benign:'良性'})[g.classification],g.riot===true?'已知公共服务':'','GreyNoise'].filter(Boolean).join(' · ')]);
  const reputation = risk.level===null ? '信誉未知' : risk.label;
  const proxyLabel = hits.length ? (scam.data.residentialProxy?'已识别住宅代理':'已识别代理') : clear?'未发现代理标记':'代理状态未知';
  let headline = reputation+' · '+proxyLabel, tone = risk.level===2?'red':hits.length || risk.level===1?'amber':risk.level===0 && clear && ratings.length>=2?'green':'gray';
  if (same) { headline='出口与直连 IPv4 相同 · '+reputation; tone='amber'; }
  if (exits.length>1) { headline='多个 IPv4 出口 · '+reputation; if(tone!=='red') tone='amber'; }
  if (g.noise===true || behavior.length) { headline='存在异常行为标记 · '+reputation; if(tone!=='red') tone='amber'; }
  if (risk.level===2) { headline=risk.label+' · '+proxyLabel; tone='red'; }
  if (det.compromised===true || scam.data.listed) { headline=det.compromised?'存在设备入侵标记':'命中外部黑名单'; tone='red'; }
  return report(node,ip,[i.country || p.countryCode,i.city || p.city].filter(Boolean).join(' · '),headline,tone,primary,detail,reputationRows);
}
main().then(htmlMessage=>$done({title:'IPInsight',htmlMessage})).catch(err=>{
  let message = String(err && err.message || '未知错误').replace(/https?:\/\/\S+/gi,'[请求地址]');
  for (const key of [config.greyNoiseKey,config.ipApiProKey]) if (key) message=message.split(key).join('[密钥]');
  message=message.slice(0,100);
  console.log('IPInsight: '+message);
  $done({title:'IPInsight',htmlMessage:'报告生成失败 · '+esc(message)});
});
