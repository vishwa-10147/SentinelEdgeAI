import matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt, numpy as np, json
from PIL import Image
plt.rcParams.update({'font.family':'DejaVu Sans','font.size':10,'axes.spines.top':False,'axes.spines.right':False,'axes.grid':True,'grid.alpha':0.3,'savefig.dpi':200,'savefig.bbox':'tight'})
B='#2f5d8a'; O='#d9822b'; G='#2e7d32'; R='#b23b3b'
# enforcement suites
s=['IPv4 enforcement\n(block, quarantine,\nrate limit, bridge)','Containment\n(learned peers)','IPv6 containment,\nquarantine & OT guard','OT micro-\nsegmentation']
n=[22,11,20,9]; t=[18.7,8.3,15.1,4.1]
fig,ax=plt.subplots(figsize=(8,3.3)); b=ax.bar(s,n,color=G)
for r,c,tt in zip(b,n,t): ax.text(r.get_x()+r.get_width()/2,c+0.4,f'{c}/{c} passed\n{tt:.1f} s',ha='center',fontsize=8.5)
ax.set_ylabel('Kernel checks'); ax.set_ylim(0,27); ax.tick_params(axis='x',labelsize=8)
ax.set_title('62 of 62 real-kernel checks passed (Linux network namespaces, nftables, FIREWALL_DRY_RUN=0)',fontsize=9.5)
plt.tight_layout(); plt.savefig('fig4_9_netns.png'); plt.close()
# lab TTD (fresh)
d=json.load(open('../../app/reports/eval/pcap-lab-20261103-170726.json'))['engine']
names={'http_lolbin':'PowerShell download','port_scan':'Port scan','host_sweep':'Host sweep','exfiltration':'Exfiltration (8 MB)','dns_tunnel':'DNS tunnelling','brute_force':'SSH guessing','kerberos_burst':'Kerberoasting','beaconing':'HTTPS beaconing','session_rhythm':'Jittered check-ins'}
items=sorted([(names[k],v['median_delay_s']) for k,v in d.items() if v['detected']],key=lambda x:x[1])
fig,ax=plt.subplots(figsize=(7,3.3)); b=ax.barh([i[0] for i in items],[max(i[1],0.3) for i in items],color=B); ax.set_xscale('log'); ax.invert_yaxis()
for r,(nm,v) in zip(b,items): ax.text(r.get_width()*1.15,r.get_y()+r.get_height()/2,'at once' if v==0 else (f'{v:.1f} s' if v<60 else f'{v/60:.1f} min'),va='center',fontsize=8.5)
ax.set_xlim(0.2,5000); ax.set_xlabel('Time to detect (s, log scale)'); ax.set_title('Lab capture re-run (3 Nov 2026): 9 of 11 attacks, 0 benign hosts alerted',fontsize=9.5)
plt.tight_layout(); plt.savefig('fig4_10_lab_ttd.png'); plt.close()
# benchmark recorded vs fresh
fig,ax=plt.subplots(1,2,figsize=(9,3.2))
lab=['Recorded\n(v2.9, PERFORMANCE.md)','Re-run\n(v2.18.2, 3 Nov 2026)']
ax[0].bar(lab,[121000,109572],color=['#9e9e9e',G]); ax[0].set_ylabel('Packets per second'); ax[0].set_title('(a) Effective capture rate')
for i,v in enumerate([121000,109572]): ax[0].text(i,v+2000,f'{v:,}',ha='center')
ax[1].bar(lab,[3843,6845],color=['#9e9e9e',G]); ax[1].set_ylabel('Flows scored per second'); ax[1].set_title('(b) Full per-flow decision rate')
for i,(v,ms) in enumerate([(3843,0.26),(6845,0.146)]): ax[1].text(i,v+100,f'{v:,} ({ms} ms)',ha='center')
for a in ax: a.tick_params(axis='x',labelsize=8.5)
plt.tight_layout(); plt.savefig('fig4_11_bench_rerun.png'); plt.close()
# wizard composite
crops=[]
for f,t in [('s_wiz1.png','Step 2: placement'),('s_wiz2.png','Step 3: capture interface'),('s_wiz3.png','Step 4: response mode'),('s_wiz4.png','Step 5: review')]:
    im=Image.open(f).convert('RGB'); W,H=im.size
    crops.append(im.crop((int(W*0.33),int(H*0.08),int(W*0.67),int(H*0.95))))
w,h=crops[0].size; m=Image.new('RGB',(w*4+30,h),'white')
for i,c in enumerate(crops): m.paste(c.resize((w,h)),(i*(w+10),0))
m.save('s_wizard_steps.png')
# modal crops
for f,box in [('s_ops_policy.png',(480,250,1920,1100)),('s_ops_compliance.png',(480,60,1920,1330)),('s_incidents.png',(480,100,1920,1250)),('s_audit.png',(480,100,1920,1320)),('s_users.png',(480,100,1920,1320))]:
    Image.open(f).convert('RGB').crop(box).save(f.replace('.png','_crop.png'))
print('ok')
