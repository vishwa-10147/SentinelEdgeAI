import matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
import numpy as np
plt.rcParams.update({'font.family':'DejaVu Sans','font.size':10,'axes.spines.top':False,'axes.spines.right':False,'axes.grid':True,'grid.alpha':0.3,'savefig.dpi':200,'savefig.bbox':'tight'})
B='#2f5d8a'; O='#d9822b'; G='#2e7d32'; R='#b23b3b'

# Fig: two-node sequence diagram
fig,ax=plt.subplots(figsize=(8,5.2)); ax.axis('off'); ax.set_xlim(0,10); ax.set_ylim(0,11)
for x,name in [(2,'Sensor\n(Raspberry Pi 5)'),(8,'Brain\n(Jetson Orin Nano / Pi)')]:
    ax.add_patch(FancyBboxPatch((x-1.7,9.8),3.4,1,boxstyle='round,pad=0.05',fc='#eef4fb',ec=B)); ax.text(x,10.3,name,ha='center',va='center',fontsize=10,weight='bold')
    ax.plot([x,x],[0.3,9.8],ls='--',color='#888')
msgs=[(2,8,9.1,'1. Enrolment request: CSR + one-time token'),(8,2,8.3,'2. Client certificate signed by private CA'),
      (2,8,7.5,'3. Flow features + sensor health  (mutual TLS, port 9443)'),(8,8,6.7,'4. Score, fuse risk, run playbook'),
      (8,2,5.9,'5. Ed25519-signed command (sequence no., expiry, TTL)'),(2,2,5.1,'6. Verify signature / sequence / expiry, apply nftables rule'),
      (2,8,4.3,'7. Acknowledgement + result'),(2,2,3.4,'8. Brain unreachable: buffer features to disk, keep basic detection'),
      (2,8,2.5,'9. Replay buffered features on reconnect'),(8,8,1.6,'10. Optional: fail over to standby brain (PostgreSQL)')]
for a,b,y,t in msgs:
    if a==b:
        ax.text(a,y-0.1,t[:3]+' '+('[Brain] ' if a==8 else '[Sensor] ')+t[3:],ha='right' if a==8 else 'left',va='center',fontsize=8.3,color='#333',bbox=dict(boxstyle='round',fc='#fff3e0',ec=O))
    else:
        ax.annotate('',xy=(b,y),xytext=(a,y),arrowprops=dict(arrowstyle='-|>',color=B,lw=1.3)); ax.text(5,y+0.12,t,ha='center',fontsize=8.5)
plt.savefig('fig3_6_twonode.png'); plt.close()

# Fig: risk severity bands + Z-score illustration
fig,ax=plt.subplots(1,2,figsize=(9,3.2))
x=np.linspace(-5,5,400); y=np.exp(-x**2/2)/np.sqrt(2*np.pi)
ax[0].plot(x,y,color=B); ax[0].fill_between(x,y,where=abs(x)>3,color=R,alpha=0.6,label='|z| > 3 : anomalous')
ax[0].fill_between(x,y,where=abs(x)<=3,color=B,alpha=0.15,label='normal (99.73%)'); ax[0].set_xlabel('Z-score of flow feature'); ax[0].set_title('(a) Per-device Z-score test'); ax[0].legend(fontsize=8)
bands=[(0,25,'Normal\n(log)','#9ccc65'),(25,50,'Medium\n(dashboard)','#ffd54f'),(50,75,'High\n(alert)','#ffa726'),(75,100,'Critical\n(respond)','#e53935')]
for a,b,l,c in bands: ax[1].barh(0,b-a,left=a,color=c,edgecolor='white'); ax[1].text((a+b)/2,0,l,ha='center',va='center',fontsize=8.5)
ax[1].set_xlim(0,100); ax[1].set_yticks([]); ax[1].set_xlabel('Fused risk score'); ax[1].set_title('(b) Risk severity bands'); ax[1].grid(False)
plt.tight_layout(); plt.savefig('fig3_8_zscore_risk.png'); plt.close()

# CIC-IDS2017 results
days=['Tuesday\n(Brute force)','Fri PM\n(Port scan)','Thu PM\n(Infiltration)','Fri AM\n(Bot beaconing)']
det=[100,100,100,50]; fp=[0.041,0.024,0.049,0.021]; src=[1.6,0.5,0.5,0.3]
fig,ax=plt.subplots(1,3,figsize=(10,3.3))
b=ax[0].bar(days,det,color=[G,G,G,O]); ax[0].set_ylim(0,110); ax[0].set_ylabel('Attack instances detected (%)'); ax[0].set_title('(a) Detection')
for r,t in zip(b,['1/1','1/1','1/1','4/8']): ax[0].text(r.get_x()+r.get_width()/2,r.get_height()+2,t,ha='center')
b=ax[1].bar(days,fp,color=B); ax[1].set_ylabel('False positives per benign flow (%)'); ax[1].set_title('(b) Flow false-positive rate')
for r,t in zip(b,fp): ax[1].text(r.get_x()+r.get_width()/2,r.get_height()+0.001,f'{t:.3f}%',ha='center',fontsize=8.5)
b=ax[2].bar(days,src,color='#7b8fa6'); ax[2].set_ylabel('Benign sources alerted (%)'); ax[2].set_title('(c) Benign hosts alerted')
for r,t,n in zip(b,src,['114/7,191','17/3,666','28/5,100','14/4,456']): ax[2].text(r.get_x()+r.get_width()/2,r.get_height()+0.03,n,ha='center',fontsize=8)
for a in ax: a.tick_params(axis='x',labelsize=7.5)
plt.tight_layout(); plt.savefig('fig4_3_cicids.png'); plt.close()

# time to detect
fig,ax=plt.subplots(figsize=(7,3))
lab=['Port scan (Fri PM)*','Brute force (Tue)','Infiltration (Thu)','Beaconing bots (Fri AM, median)']
v=[0.7,1.9,14.1,67]
b=ax.barh(lab,v,color=[G,B,B,O]); ax.set_xlabel('Time to detect (minutes)'); ax.set_xscale('log'); ax.invert_yaxis()
for r,t in zip(b,['42 s','114 s','846 s','67 min']): ax.text(r.get_width()*1.1,r.get_y()+r.get_height()/2,t,va='center',fontsize=9)
ax.set_xlim(0.3,300); plt.tight_layout(); plt.savefig('fig4_4_ttd.png'); plt.close()

# Lab vs suricata matrix
attacks=['Port scan (400 ports)','Host sweep (445/100 hosts)','SSH password guessing','HTTPS beaconing (60 s)','Jittered check-ins (±50%)','DNS tunnelling','Kerberoasting','8 MB upload to new host','PowerShell download (HTTP)','Log4Shell attempt','SQL injection (sqlmap)']
eng=[1,1,1,1,1,1,1,1,1,0,0]; sur=[0,0,0,0,0,0,0,0,1,1,1]
ttd=['1 s','3 s','20 s','7 min','10 min','15 s','22 s','4 s','at once','–','–']; tts=['–']*8+['at once']*3
fig,ax=plt.subplots(figsize=(7.5,5))
M=np.array([eng,sur]).T
ax.imshow(M,cmap=matplotlib.colors.ListedColormap(['#f3d3d3','#c8e6c9']),aspect='auto')
for i in range(len(attacks)):
    ax.text(0,i,('Detected, '+ttd[i]) if eng[i] else 'Missed',ha='center',va='center',fontsize=8.5)
    ax.text(1,i,('Detected, '+tts[i]) if sur[i] else 'Missed',ha='center',va='center',fontsize=8.5)
ax.set_xticks([0,1]); ax.set_xticklabels(['SentinelEdgeAI\n(9 / 11)','Suricata 7 + ET Open\n(3 / 11)']); ax.xaxis.tick_top()
ax.set_yticks(range(len(attacks))); ax.set_yticklabels(attacks,fontsize=9); ax.grid(False)
for s in ax.spines.values(): s.set_visible(False)
plt.tight_layout(); plt.savefig('fig4_5_lab_vs_suricata.png'); plt.close()

# performance before / after
fig,ax=plt.subplots(1,2,figsize=(9,3.3))
ax[0].bar(['Before\n(Scapy)','After\n(AF_PACKET)'],[4900,121000],color=['#9e9e9e',G]); ax[0].set_yscale('log'); ax[0].set_ylabel('Packets per second (log)'); ax[0].set_title('(a) Effective capture rate')
for i,t in enumerate(['~4,900','~121,000']): ax[0].text(i,[4900,121000][i]*1.15,t,ha='center')
ax[1].bar(['Before','After'],[124,3843],color=['#9e9e9e',G]); ax[1].set_ylabel('Flows scored per second'); ax[1].set_title('(b) Full per-flow decision rate')
for i,t in enumerate(['124 (8 ms)','3,843 (0.26 ms)']): ax[1].text(i,[124,3843][i]+60,t,ha='center')
plt.tight_layout(); plt.savefig('fig4_6_perf.png'); plt.close()

# flood memory
fig,ax=plt.subplots(figsize=(7,3.2))
ax.plot([0,40],[246,1218],'-o',color=R,label='v2.9.1 (unbounded tables)'); ax.annotate('still rising',(40,1218),(48,1150),fontsize=8.5,arrowprops=dict(arrowstyle='->'))
ax.plot([0,180],[244,460],'-o',color=G,label='v2.9.2 (bounded, 100,000-flow cap)'); ax.set_xlabel('Seconds into SYN flood (~310,000 packets/s)'); ax.set_ylabel('Engine memory (MB)'); ax.legend(fontsize=8.5)
ax.text(120,520,'~460 MB after 180 s,\nlevelling off',fontsize=8.5,color=G)
ax.text(0,-0.28,'Measured start and end points only (docs/PERFORMANCE.md); lines join them.',transform=ax.transAxes,fontsize=7.5,color='#555')
plt.tight_layout(); plt.savefig('fig4_7_flood.png'); plt.close()

# latency
fig,ax=plt.subplots(figsize=(7,3))
d=['Tue','Fri PM','Thu PM','Fri AM']; p50=[0.043,0.366,0.046,0.042]; p99=[0.204,1.022,0.21,0.155]
x=np.arange(4); ax.bar(x-0.2,p50,0.4,label='p50',color=B); ax.bar(x+0.2,p99,0.4,label='p99',color=O)
ax.set_xticks(x); ax.set_xticklabels(['Tuesday','Friday afternoon','Thursday afternoon','Friday morning']); ax.set_ylabel('Decision latency per flow (ms)'); ax.legend()
for i in range(4): ax.text(i+0.2,p99[i]+0.02,f'{p99[i]:.2f}',ha='center',fontsize=8)
plt.tight_layout(); plt.savefig('fig4_8_latency.png'); plt.close()
print('done')

# tests by area
areas=['API role checks\n(every endpoint)','Authentication &\nweb security','Detection &\nmodels','Enforcement &\nresponse','Integrations &\noperations','Two-node, fleet\n& updates']
cnt=[511,140,126,124,110,73]
fig,ax=plt.subplots(figsize=(8,3.4)); b=ax.bar(areas,cnt,color=[B,B,G,R,O,'#7b8fa6'])
for r,c in zip(b,cnt): ax.text(r.get_x()+r.get_width()/2,c+8,str(c),ha='center')
ax.set_ylabel('Automated tests'); ax.tick_params(axis='x',labelsize=8.5); ax.set_title('1,084 tests collected: 1,076 passed, 8 skipped, 0 failed (Raspberry Pi 5, 9 min 30 s)',fontsize=9.5)
plt.tight_layout(); plt.savefig('fig4_1_tests.png'); plt.close()

# synthetic
cls=['Exfiltration','Port scan','Host sweep','DNS tunnel','DGA','Brute force','Beaconing']; dl=[0.0,2.4,4.3,5.7,24.2,29.2,836.8]
fig,ax=plt.subplots(figsize=(7,3)); b=ax.barh(cls,[max(x,0.5) for x in dl],color=B); ax.set_xscale('log'); ax.invert_yaxis()
for r,x in zip(b,dl): ax.text(r.get_width()*1.15,r.get_y()+r.get_height()/2,f'{x:g} s   (6/6)',va='center',fontsize=8.5)
ax.set_xlabel('Median time to detect (s, log scale)'); ax.set_xlim(0.4,5000); ax.set_title('42/42 attacks detected, 0 false positives on 73,023 benign events',fontsize=9.5)
plt.tight_layout(); plt.savefig('fig4_2_synthetic.png'); plt.close()
