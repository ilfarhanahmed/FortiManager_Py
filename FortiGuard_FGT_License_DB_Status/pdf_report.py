"""Static, paginated FortiGuard PDF report from collected records."""
from datetime import datetime, timezone
from html import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A3, landscape
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, LongTable, TableStyle, PageBreak


def export_pdf(path, rows, devices, unknown, warning, host):
    navy=colors.HexColor('#23344c'); muted=colors.HexColor('#52657a')
    red=colors.HexColor('#b91c1c'); amber=colors.HexColor('#a65b08'); green=colors.HexColor('#15803d')
    styles=getSampleStyleSheet()
    styles.add(ParagraphStyle(name='CellFG',fontName='Helvetica',fontSize=8,leading=10,splitLongWords=True,textColor=navy))
    styles.add(ParagraphStyle(name='HeaderFG',parent=styles['CellFG'],fontName='Helvetica-Bold',textColor=colors.white))
    styles.add(ParagraphStyle(name='MetricFG',fontName='Helvetica',fontSize=11,leading=19,textColor=navy))
    styles['Title'].textColor=navy; styles['Title'].fontSize=26; styles['Title'].leading=31
    styles['Heading1'].textColor=navy; styles['Heading2'].textColor=navy
    doc=SimpleDocTemplate(str(path),pagesize=landscape(A3),leftMargin=36,rightMargin=36,topMargin=42,bottomMargin=42,title='FortiGuard Fleet Monitoring Report')
    story=[]
    def p(value,style='CellFG',color=None):
        s=escape(str(value if value is not None else 'N/A')).replace('\n','<br/>')
        if color: s=f'<font color="{color.hexval()}">{s}</font>'
        return Paragraph(s,styles[style])
    def heading(s): story.append(Paragraph(s,styles['Heading1']))
    def table(headers, records, widths, highlights=None):
        data=[[p(x,'HeaderFG') for x in headers]]
        for i,record in enumerate(records):
            data.append([p(x,color=highlights(i,j) if highlights else None) for j,x in enumerate(record)])
        t=LongTable(data,colWidths=[doc.width*w/sum(widths) for w in widths],repeatRows=1,hAlign='LEFT',splitByRow=1,splitInRow=1)
        t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),navy),('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,colors.HexColor('#f2f5f9')]),('VALIGN',(0,0),(-1,-1),'TOP'),('TOPPADDING',(0,0),(-1,-1),6),('BOTTOMPADDING',(0,0),(-1,-1),6),('LINEBELOW',(0,0),(-1,0),0.5,navy)]))
        story.append(t)
    stamp=datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    story.extend([Paragraph('FortiGuard Fleet Monitoring Report',styles['Title']),p(f'FortiManager: {host} | Generated: {stamp}','MetricFG'),Spacer(1,18)])
    heading('Fleet summary')
    metrics=[('Inventory devices',len(devices)),('Successful queries',sum(d['query_status']=='Success' for d in devices)),('Failed / batch error',sum(d['query_status'] in ('Failed','Batch error') for d in devices)),('Not returned',sum(d['query_status']=='Not returned' for d in devices)),('No matching data',sum(d['query_status']=='No data' for d in devices)),('Unclassified inventory',len(unknown)),('Database objects',len(rows)),('Licensed objects',sum(r['status']=='licensed' for r in rows)),('Expired objects',sum(r['status']=='expired' for r in rows)),(f'Expiring within {warning} days',sum(r['soon'] for r in rows)),('Update failures',sum(r['failed'] for r in rows))]
    table(['Metric','Count','Metric','Count'],[list(metrics[i])+list(metrics[i+1] if i+1<len(metrics) else ('','')) for i in range(0,len(metrics),2)],[4,1,4,1])
    story.append(Spacer(1,12)); heading('Items requiring attention')
    issues=[]
    for d in devices:
        if d['query_status']!='Success': issues.append([d['device'],d['adom'],'Device query',d['query_status'],d['error'] or 'No matching downloaded objects'])
    for r in rows:
        reasons=[]
        if r['status']=='expired': reasons.append('Expired')
        if r['soon']: reasons.append(f"Expires in {r['days']} days")
        if r['failed']: reasons.append('Update failure: '+r['result'])
        if reasons: issues.append([r['device'],r['adom'],r['database'], '; '.join(reasons),f"Version {r['version']} | Expiry {r['expiry']}"])
    if issues: table(['FortiGate','ADOM','Object / source','Finding','Details'],issues,[2,1.4,2,3,4],lambda i,j:red if j==3 and ('Expired' in issues[i][3] or 'failure' in issues[i][3].lower() or 'failed' in issues[i][3].lower()) else amber if j==3 else None)
    else: story.append(p('No flagged issues in the collected data. This does not establish that excluded devices are healthy.','MetricFG'))
    if unknown: story.extend([Spacer(1,10),p('Excluded unclassified inventory: '+', '.join(unknown))])
    story.extend([Spacer(1,12),p('Scope: downloaded_fds_object only. Counts are database objects, not unique contracts. Expiry warnings use the configured threshold; update failure recognition is heuristic. All timestamps are UTC. API permissions determine inventory visibility.')])
    story.append(PageBreak()); heading('Device query summary')
    keys=['device','adom','serial','firmware','count','query_status','error']
    table(['FortiGate','ADOM','Serial','FortiOS','Objects','Query status','Error'],[[d.get(k,'') for k in keys] for d in devices],[2,1.5,2,1.3,.8,1.5,5],lambda i,j: (green if devices[i]['query_status']=='Success' else red) if j==5 else None)
    story.append(PageBreak()); heading('Database and license details')
    keys=['device','adom','serial','firmware','database','entitlement','version','status','expiry','days','last_update','last_attempt','method','result']
    headers=['FortiGate','ADOM','Serial','FortiOS','Database','Entitlement','DB version','License','Expiry (UTC)','Days left','Last update (UTC)','Last attempt (UTC)','Method','Update result']
    def highlight(i,j):
        r=rows[i]
        if j in (7,8,9): return red if r['status']=='expired' else amber if r['soon'] else green if j==7 and r['status']=='licensed' else None
        if j==13 and r['failed']: return red
    if rows: table(headers,[[r.get(k,'N/A') for k in keys] for r in rows],[1.5,1,1.5,1,1.6,.8,1,1,1.3,.65,1.3,1.3,.8,1.3],highlight)
    else: story.append(p('No matching database objects were returned.'))
    def footer(c,d):
        w,h=d.pagesize; c.setStrokeColor(colors.HexColor('#dce3ed')); c.line(36,31,w-36,31); c.setFont('Helvetica',8); c.setFillColor(muted); c.drawString(36,19,'FortiGuard Fleet Monitoring | Read-only API report | UTC'); c.drawRightString(w-36,19,f'Page {d.page}')
    doc.build(story,onFirstPage=footer,onLaterPages=footer)
