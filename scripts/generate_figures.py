"""Generate seven report figures from the original Final result ZIP. Usage: python generate_figures.py path/to/results.zip"""
import sys, zipfile
from pathlib import Path
import pandas as pd
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
z=zipfile.ZipFile(sys.argv[1]); out=Path(__file__).parent
plt.rcParams.update({'font.size':11,'axes.labelsize':11,'xtick.labelsize':10,'ytick.labelsize':10,'legend.fontsize':10})
def read(p): return pd.read_csv(z.open('Final result/'+p))
a=read('performance/classification_metrics.csv'); b=read('external_evaluation/predictions/11_evaluation_metrics.csv'); d=read('external_evaluation/predictions/11_top_feature_drift.csv')
labels=['Storage AE','Storage temporal','Storage IF','Memory AE','Memory temporal','Memory IF','Original DTBAD']
b=b.set_index('method').loc[list(a.method[:-1])+['DTBAD_original','DTBAD_combined']].reset_index()
def save(fig,n):
 fig.tight_layout(); fig.savefig(out/f'figure_{n}.png',dpi=300,bbox_inches='tight'); plt.close(fig)
def metrics(df,names,n):
 fig,ax=plt.subplots(figsize=(8,4.5)); x=np.arange(len(df)); w=.2
 for i,(k,l) in enumerate([('accuracy','Accuracy'),('precision','Precision'),('recall','Recall'),('f1_score','F1-score')]): ax.bar(x+(i-1.5)*w,df[k]*100,w,label=l)
 ax.set_xticks(x,names,rotation=30,ha='right'); ax.set_ylabel('Performance (%)'); ax.set_ylim(0,110); ax.legend(ncol=2); save(fig,n)
def confusion(df,names,n,cols):
 fig,axs=plt.subplots(1,len(df),figsize=(3*len(df),3.4),squeeze=False)
 for ax,(_,r),name in zip(axs.flat,df.iterrows(),names):
  m=np.array([[r[cols[0]],r[cols[1]]],[r[cols[2]],r[cols[3]]]]); ax.imshow(m,cmap='Blues',vmin=0,vmax=max(1,m.max()));
  for (i,j),v in np.ndenumerate(m): ax.text(j,i,str(int(v)),ha='center',va='center',color='white' if v>m.max()/2 else 'black')
  ax.set_xticks([0,1],['Benign','Positive'],rotation=25); ax.set_yticks([0,1],['Benign','Positive']); ax.set_xlabel('Predicted'); ax.set_ylabel('Actual'); ax.set_title(name,fontsize=11)
 save(fig,n)
metrics(a,labels,1); confusion(a.iloc[[0,3,6]],['Storage AE','Memory AE','Original DTBAD'],2,['tn','fp','fn','tp'])
fig,ax=plt.subplots(figsize=(7,4)); ax.barh(labels[::-1],a.roc_auc.iloc[::-1]*100); ax.set_xlabel('ROC-AUC (%)'); ax.set_xlim(0,100); save(fig,3)
metrics(b,labels+['Conservative DTBAD'],4); confusion(b.iloc[-2:],['Original DTBAD','Conservative DTBAD'],5,['TN','FP','FN','TP'])
q=d[((d.execution_id=='FireFox_Own') & d.feature.isin(['read_size_variance','write_gpa_variance','read_gpa_variance']))|((d.execution_id=='Office_Own') & d.feature.isin(['write_gpa_variance','read_gpa_variance']))].copy(); fig,ax=plt.subplots(figsize=(7,4)); ax.barh(q.execution_id.str.replace('_Own','')+' — '+q.feature.str.replace('_',' '),q.mean_abs_z); ax.set_xlabel('Mean absolute standardized deviation'); save(fig,6)
# Parse the original DTBAD table in the external detection report, retaining its reported precision.
s=z.read('Final result/external_evaluation/11_detection_report.txt').decode().split('ORIGINAL DTBAD PREDICTION (BEFORE FP MITIGATION)')[1].split('FINAL DTBAD')[0]; rows=[l.split() for l in s.splitlines() if l.strip() and 'execution_id' not in l]; names=[r[0].replace("Ryku_Open", "Ryuk_Open") for r in rows]; scores=[float(r[-2]) for r in rows]; threshold=float(rows[0][-1]); fig,ax=plt.subplots(figsize=(7,4)); ax.bar(names,scores); ax.axhline(threshold,linestyle='--',color='black',label=f'Threshold ({threshold})'); ax.set_yscale('log'); ax.set_ylabel('Combined anomaly score (log scale)'); ax.tick_params(axis='x',rotation=35); ax.legend(); save(fig,7)
