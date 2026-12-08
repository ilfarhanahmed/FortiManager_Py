#!/usr/bin/env python3

import argparse
import configparser
import csv
import html
import math
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
import requests

RESOURCE = '/api/v2/monitor/license/status?vdom=root'
FIELDS = ['device','adom','serial','firmware','database','entitlement','version','status','expiry','days','last_update','last_attempt','method','result']
HEADERS = ['FortiGate','ADOM','Serial','FortiOS','Database','Entitlement','DB version','License status','Expiry (UTC)','Days left','Last update (UTC)','Last attempt (UTC)','Method','Update result']


def number(v, default=0):
    try:
        n = float(v)
        return n if math.isfinite(n) else default
    except (ValueError, TypeError):
        return default


def utc(v):
    try:
        return datetime.fromtimestamp(float(v), timezone.utc).strftime('%Y-%m-%d %H:%M:%S') if number(v)>0 else 'N/A'
    except (ValueError, TypeError, OSError, OverflowError):
        return 'N/A'


def text(v):
    return 'N/A' if v is None or v == '' else str(v)


def status_text(v, prefix):
    return text(v).removeprefix(prefix).replace('_', ' ')


def scan(obj):
    if isinstance(obj, dict):
        for k,v in obj.items():
            if isinstance(v, dict) and v.get('type') == 'downloaded_fds_object':
                yield k,v
            else:
                yield from scan(v)
    elif isinstance(obj,list):
        for v in obj:
            yield from scan(v)


class FMG:
    def __init__(self, settings, base):
        host = settings['host'].strip().rstrip('/')
        if '://' not in host:
            host = 'https://' + host
        parsed = urlsplit(host)
        if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path:
            raise ValueError('host must be an HTTPS origin, e.g. https://fmg.example.com')
        key = settings['api_key'].strip()
        if not key or key == 'REPLACE_WITH_API_KEY':
            raise ValueError('Set api_key in config.ini')
        self.url = host + '/jsonrpc'
        self.timeout = settings.getint('request_timeout',180)
        self.session = requests.Session()
        self.session.headers.update({'Authorization': 'Bearer '+key, 'Content-Type':'application/json'})
        ca = settings.get('ca_bundle','').strip()
        self.session.verify = str((base/ca).resolve()) if ca else settings.getboolean('verify_tls',True)
        if not self.session.verify:
            print('WARNING: TLS certificate verification is disabled.', file=sys.stderr)
        self.id = 0

    def rpc(self, method, url, data=None):
        self.id += 1
        param = {'url':url}
        if data is not None:
            param['data'] = data
        response = self.session.post(self.url, json={'id':self.id,'method':method,'verbose':1,'params':[param]}, timeout=(15,self.timeout), allow_redirects=False)
        if response.status_code != 200:
            raise RuntimeError(f'HTTP {response.status_code} from FortiManager')
        payload = response.json()
        result = payload.get('result',[])
        if not result:
            raise RuntimeError('No JSON-RPC result returned')
        for item in result:
            status = item.get('status',{})
            if number(status.get('code'),-999) != 0:
                raise RuntimeError(f"JSON-RPC {status.get('code')}: {status.get('message','Unknown error')}")
        return result[0].get('data')

def inventory_from(data):
    if not isinstance(data,list):
        raise ValueError('Unexpected inventory response (expected list)')
    devices = {}
    unknown = []
    for d in data:
        os_type = str(d.get('os_type','')).lower()
        if os_type != 'fos':
            if not os_type or os_type.isdigit():
                unknown.append(text(d.get('name')))
            continue
        name = d.get('name')
        if not name:
            unknown.append('Unnamed FortiGate')
            continue
        adom = d.get('adom') or d.get('adom_name') or 'N/A'
        if isinstance(adom,dict):
            adom = adom.get('name','N/A')
        target = 'device/'+name
        if target in devices:
            raise ValueError(f'Duplicate inventory name {name}; name-based targeting is ambiguous')
        devices[target] = {'device':name,'adom':text(adom),'serial':text(d.get('sn') or d.get('serial')),'firmware':'N/A','count':0,'query_status':'Not returned','error':''}
    return devices,unknown


def process_batch(entries, targets, devices, rows, warning, now):
    if not isinstance(entries,list):
        raise ValueError('Unexpected proxy data (expected list)')
    for e in entries:
        target = str(e.get('target','')).lstrip('/')
        if target not in targets and target.startswith('adom/') and '/device/' in target:
            target = 'device/'+target.split('/device/',1)[1]
        if target not in targets and 'device/'+target in targets:
            target = 'device/'+target
        if target not in targets:
            print(f'WARNING: Unmatched proxy target: {target}',file=sys.stderr)
            continue
        d = devices[target]
        if d['query_status'] != 'Not returned':
            continue
        f = e.get('response')
        status = e.get('status') or {}
        if not isinstance(status,dict):
            status = {'code':status}
        if not isinstance(f,dict) or number(status.get('code',0),-999)!=0 or number(f.get('http_status',200),500)>=400 or f.get('status')=='error':
            d['query_status']='Failed'
            d['error']=text(status.get('message') if number(status.get('code',0),-999)!=0 else (f or {}).get('message') if isinstance(f,dict) else 'No valid FortiGate response')
            if d['error']=='N/A':
                d['error']=f"Proxy code: {status.get('code','N/A')}; HTTP: {f.get('http_status','N/A') if isinstance(f,dict) else 'N/A'}"
            continue
        d['serial']=text(f.get('serial') or d['serial'])
        d['firmware']=text(f.get('version'))
        for name,v in scan(f):
            expiry=number(v.get('expires'))
            days=math.ceil((expiry-now)/86400) if expiry>0 else None
            expired=v.get('status')=='expired' or (expiry>0 and expiry<=now)
            result=status_text(v.get('last_update_result_status'),'update_result_')
            rows.append(dict(device=d['device'],adom=d['adom'],serial=d['serial'],firmware=d['firmware'],database=name,entitlement=text(v.get('entitlement')),version=text(v.get('version')),status='expired' if expired else text(v.get('status')),expiry=utc(expiry),days=days if days is not None else 'N/A',last_update=utc(v.get('last_update')),last_attempt=utc(v.get('last_update_attempt')),method=status_text(v.get('last_update_method_status'),'update_method_'),result=result,soon=not expired and days is not None and days<=warning,failed=any(s in result.lower() for s in ('fail','error','timeout'))))
            d['count']+=1
        d['query_status']='Success' if d['count'] else 'No data'


def csv_value(v):
    if isinstance(v,(int,float)):
        return v
    s=str(v)
    return "'"+s if s.lstrip().startswith(('=','+','-','@')) or s.startswith(('\t','\r','\n')) else s


def write_csv(path, records, fields):
    with path.open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.writer(f)
        writer.writerow(fields)
        writer.writerows([csv_value(r.get(k,'')) for k in fields] for r in records)


def esc(v):
    return html.escape(str(v),quote=True)


def report(path, rows, devices, unknown, warning):
    metrics=[('Inventory',len(devices)),('Returned',sum(d['query_status']!='Not returned' and d['query_status']!='Batch error' for d in devices)),('Successful',sum(d['query_status']=='Success' for d in devices)),('Failed / batch error',sum(d['query_status'] in ('Failed','Batch error') for d in devices)),('Not returned',sum(d['query_status']=='Not returned' for d in devices)),('No data',sum(d['query_status']=='No data' for d in devices)),('Database objects',len(rows)),('Licensed',sum(r['status']=='licensed' for r in rows)),('Expired',sum(r['status']=='expired' for r in rows)),('Expiring soon',sum(r['soon'] for r in rows)),('Update failures',sum(r['failed'] for r in rows)),('Unclassified inventory',len(unknown))]
    cards=''.join(f'<article>{esc(k)}<strong>{v}</strong></article>' for k,v in metrics)
    def options(key):
        return ''.join(f'<option>{esc(v)}</option>' for v in sorted({r[key] for r in rows}))
    detail=[]
    for r in rows:
        attrs=' '.join(f'data-{k}="{esc(r[k])}"' for k in ('device','adom','database','status','result'))+f' data-soon="{int(r["soon"])}" data-failed="{int(r["failed"])}"'
        cells=[]
        for k in FIELDS:
            cls=''
            if k in ('status','expiry','days'):
                cls='red' if r['status']=='expired' else 'orange' if r['soon'] else 'green' if k=='status' and r['status']=='licensed' else ''
            if k=='result': cls='red' if r['failed'] else 'green' if r['result'].lower() in ('success','ok','updated') else ''
            cells.append(f'<td class="{cls}">{esc(r[k])}</td>')
        detail.append(f'<tr {attrs}>'+''.join(cells)+'</tr>')
    df=['device','adom','serial','firmware','count','query_status','error']
    device_rows=''.join('<tr>'+''.join(f'<td>{esc(d[k])}</td>' for k in df)+'</tr>' for d in devices)
    header=lambda values: ''.join(f'<th>{esc(v)}</th>' for v in values)
    document='''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>FortiGuard Fleet Monitoring</title><style>
*{box-sizing:border-box}body{font:14px system-ui,Arial;color:#243247;background:#f3f6fa;padding:24px;margin:0}h1{margin:0}h2{margin-top:28px;font-size:19px}.muted{color:#64748b}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin:22px 0}article{background:white;padding:14px;border:1px solid #dce3ed;border-radius:8px}article strong{display:block;font-size:28px;margin-top:5px}.red{color:#b91c1c;font-weight:bold}.green{color:#15803d;font-weight:bold}.orange{color:#b45309;font-weight:bold}.filters{display:flex;flex-wrap:wrap;gap:8px}input,select,button{font:inherit;padding:9px;border:1px solid #cbd5e1;border-radius:5px;background:white}button,th{cursor:pointer}.scroll{overflow:auto;max-height:620px;background:white;border:1px solid #dce3ed;border-radius:6px}table{width:100%;border-collapse:collapse;white-space:nowrap}th{position:sticky;top:0;background:#23344c;color:white;text-align:left}td,th{padding:10px;border-bottom:1px solid #e5e7eb}tr:nth-child(even){background:#f8fafc}tr[hidden]{display:none}</style></head><body>'''
    document+=f'<h1>FortiGuard Fleet Monitoring</h1><p class="muted">Generated {esc(datetime.now(timezone.utc).isoformat(timespec="seconds"))} | UTC | Read-only API report</p><div class="cards">{cards}</div>'
    document+=f'<h2>Database and license details</h2><div class="filters"><select id="device" aria-label="Device"><option value="">All devices</option>{options("device")}</select><select id="adom" aria-label="ADOM"><option value="">All ADOMs</option>{options("adom")}</select><select id="database" aria-label="Database"><option value="">All databases</option>{options("database")}</select><select id="status" aria-label="License status"><option value="">All statuses</option><option>licensed</option><option>expired</option><option value="soon">Expiring soon</option></select><select id="result" aria-label="Update result"><option value="">All update results</option><option value="failed">Failures</option>{options("result")}</select><input id="search" placeholder="Search all fields" aria-label="Search"><button id="reset">Reset</button><button id="export">Export filtered CSV</button></div><p id="count" class="muted"></p><div class="scroll"><table id="details"><thead><tr>{header(HEADERS)}</tr></thead><tbody>{"".join(detail)}</tbody></table></div>'
    document+=f'<h2>Device query summary</h2><div class="scroll"><table><thead><tr>{header(["Device","ADOM","Serial","FortiOS","Objects","Query status","Error"])}</tr></thead><tbody>{device_rows}</tbody></table></div><p class="muted">Source: {RESOURCE} | type = downloaded_fds_object | Warning: {warning} days | Update failure classification is heuristic. ADOM is shown only when available from inventory.</p>'
    if unknown: document+='<p class="orange">Unclassified inventory (excluded): '+esc(', '.join(unknown))+'</p>'
    document+='''<script>
const $=id=>document.getElementById(id), table=$('details'), ids=['device','adom','database','status','result','search'];
const all=()=>Array.from(table.tBodies[0].rows);
function filter(){let n=0;const [d,a,b,s,u,q]=ids.map(id=>$(id).value);all().forEach(r=>{const x=r.dataset;r.hidden=!((!d||x.device===d)&&(!a||x.adom===a)&&(!b||x.database===b)&&(!s||(s==='soon'?x.soon==='1':x.status===s))&&(!u||(u==='failed'?x.failed==='1':x.result===u))&&(!q||r.textContent.toLowerCase().includes(q.toLowerCase())));if(!r.hidden)n++});$('count').textContent=`Showing ${n} of ${all().length} objects`}
ids.forEach(id=>$(id).addEventListener('input',filter));$('reset').onclick=()=>{ids.forEach(id=>$(id).value='');filter()};let col=-1,asc=true;Array.from(table.tHead.rows[0].cells).forEach((th,i)=>th.onclick=()=>{asc=col===i?!asc:true;col=i;all().sort((a,b)=>(asc?1:-1)*a.cells[i].textContent.localeCompare(b.cells[i].textContent,undefined,{numeric:true})).forEach(r=>table.tBodies[0].append(r))});
function cell(s){if(/^[=+@-]/.test(s.trim())&&!/^-?\\d+(\\.\\d+)?$/.test(s))s="'"+s;return '"'+s.replace(/"/g,'""')+'"'}
$('export').onclick=()=>{const lines=[Array.from(table.tHead.rows[0].cells,c=>cell(c.textContent)).join(','),...all().filter(r=>!r.hidden).map(r=>Array.from(r.cells,c=>cell(c.textContent)).join(','))];const url=URL.createObjectURL(new Blob(['\\ufeff'+lines.join('\\r\\n')],{type:'text/csv;charset=utf-8'}));const a=document.createElement('a');a.href=url;a.download='fortiguard_filtered.csv';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)};filter();</script></body></html>'''
    path.write_text(document,encoding='utf-8')

# farhan.ch
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path,default=Path(__file__).with_name('config.ini'))
    args=parser.parse_args(); cfg=configparser.ConfigParser(interpolation=None)
    try:
        if not cfg.read(args.config,encoding='utf-8'): raise ValueError('Configuration file not found')
        base=args.config.resolve().parent
        fmg=FMG(cfg['fortimanager'],base)
        batch=cfg['fortimanager'].getint('batch_size',25)
        warning=cfg['report'].getint('expiry_warning_days',30)
        if batch<1 or warning<0: raise ValueError('Invalid batch size or expiry warning threshold')
        # Generate a unique timestamp for each report run
        run_timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S_%f")
        
        # Base report directory
        report_base = (
            base / cfg['report'].get('output_dir', 'reports')
        ).resolve()

        # Create a separate directory for each execution
        out = report_base / run_timestamp
        
        print('Retrieving FortiGate inventory...')
        devices,unknown=inventory_from(fmg.rpc('get','/dvmdb/device'))
        if unknown: print(f'WARNING: {len(unknown)} inventory entries have unclassified os_type.',file=sys.stderr)
        if not devices: raise ValueError('No FortiGates identified with os_type=fos; inspect inventory and permissions')
        targets=list(devices); rows=[]; now=time.time()
        for start in range(0,len(targets),batch):
            group=targets[start:start+batch]
            print(f'Querying devices {start+1}-{start+len(group)} of {len(targets)}...',flush=True)
            try:
                result=fmg.rpc('exec','sys/proxy/json',{'action':'get','resource':RESOURCE,'target':group})
                process_batch(result,set(group),devices,rows,warning,now)
            except (requests.RequestException,ValueError,RuntimeError) as exc:
                print(f'Batch failed: {type(exc).__name__}: {exc}',file=sys.stderr)
                for t in group:
                    if devices[t]['query_status']=='Not returned': devices[t].update(query_status='Batch error',error=str(exc))
        rows.sort(key=lambda r:(r['device'].lower(),r['database'].lower()))
        device_list=sorted(devices.values(),key=lambda d:d['device'].lower())
        for d in device_list:
            if d['query_status']=='Not returned':d['error']='No proxy response returned for inventory target'
        out.mkdir(parents=True, exist_ok=False)
        write_csv(out/'fortiguard_databases.csv',rows,FIELDS)
        write_csv(out/'fortiguard_devices.csv',device_list,['device','adom','serial','firmware','count','query_status','error'])
        report(out/'fortiguard_dashboard.html',rows,device_list,unknown,warning)
        if cfg['report'].getboolean('pdf_enabled', True):
            from pdf_report import export_pdf
            export_pdf(out/'fortiguard_report.pdf', rows, device_list, unknown, warning, fmg.url.removesuffix('/jsonrpc'))
        print(f'Reports saved to {out} ({len(rows)} database objects, {len(devices)} inventory devices)')
        return 2 if unknown or any(d['query_status']!='Success' for d in device_list) else 0
    except (requests.RequestException,ValueError,RuntimeError,KeyError,configparser.Error,OSError,ImportError) as exc:
        print(f'ERROR: {exc}',file=sys.stderr); return 1

if __name__=='__main__':
    sys.exit(main())
