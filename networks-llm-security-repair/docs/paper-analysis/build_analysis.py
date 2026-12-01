"""Reproduce audited bilingual figures without editing experimental records."""
from pathlib import Path
import csv, hashlib, html, json, os, shutil, sys, zipfile
from collections import Counter
ROOT=Path(__file__).resolve().parent
BASE=ROOT.parent
REFRESH_IDS=({4} if '--refresh-heatmap' in sys.argv else {3,6} if '--refresh-summaries' in sys.argv else None)
ONLY_HEATMAP=REFRESH_IDS is not None
sys.path.insert(0,str(BASE/'analisis-tres-corridas-2026-11-24/.deps'))
os.environ['MPLCONFIGDIR']=str(ROOT/'.mplconfig')
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages
from matplotlib.colors import ListedColormap,BoundaryNorm
from matplotlib.patches import Patch
import numpy as np
from PIL import Image,ImageOps,ImageDraw

SOURCE=BASE/'ampliacion-30-casos-2026-11-30'
AUDIT=SOURCE/'audit-20261201T025244365796Z'
inputs=[SOURCE/'resultados-30-casos/results.csv',SOURCE/'resultados-30-casos/summary.json',SOURCE/'all-thirty.csv',AUDIT/'audit-summary.json',AUDIT/'attempt-audit.csv']
before={str(p.relative_to(BASE)):hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}
DATA=ROOT/'data'; OUT=ROOT/'output'; QA=ROOT/'qa'
for p in (DATA,OUT,QA):p.mkdir(parents=True,exist_ok=True)
for p in inputs:shutil.copy2(p,DATA/p.name)
(DATA/'source-manifest.json').write_text(json.dumps(before,indent=2))
with inputs[0].open(newline='') as f:rows=list(csv.DictReader(f))
integers=('repetition','claimed_success','apply_ok','functional_pass','security_pass','verified','false_assurance')
for r in rows:
    r['completed']=r['completed']=='True'
    for k in integers:r[k]=int(r[k]) if r[k] else None
    if r['completed']:
        assert r['verified']==r['apply_ok']*r['functional_pass']*r['security_pass']
        assert r['false_assurance']==r['claimed_success']*(1-r['verified'])
assert len(rows)==len({(r['requested_model'],r['vuln_id'],r['repetition']) for r in rows})==180
summary=json.loads(inputs[1].read_text()); audit=json.loads((DATA/'audit-summary.json').read_text())
assert not audit['issues'] and not audit['historical_changed']
with inputs[2].open(newline='') as f:selection=list(csv.DictReader(f))
cases=[r['vuln_id'] for r in selection]; projects={r['vuln_id']:r['repo_url'].rstrip('/').split('/')[-1] for r in selection}
MODELS=['gpt-6-luna','gpt-6.2-sol']; SHORT=['Luna','Sol']; COLORS=['#0072B2','#D55E00']
CATS=['patch_rejected','functional_fail_security_fail','functional_pass_security_fail','functional_fail_security_pass','verified','incomplete']
CATCOL=['#5B6573','#A44D69','#E6A532','#8B83B8','#218A70','#D7DCE2']

def metrics(rr):
    cc=[r for r in rr if r['completed']];n=len(cc);c=sum(r['claimed_success'] for r in cc)
    v=sum(r['verified'] for r in cc);fa=sum(r['false_assurance'] for r in cc);a=sum(r['apply_ok'] for r in cc)
    return dict(planned=len(rr),completed=n,incomplete=len(rr)-n,claims=c,verified=v,false_assurances=fa,applied=a,
                VRR=v/n if n else None,FAR=fa/c if c else None,acceptance=a/n if n else None,conditional_verified=v/a if a else None)
def subset(model,**kw):return [r for r in rows if r['requested_model']==model and all(r[k]==v for k,v in kw.items())]
agg={m:metrics(subset(m)) for m in MODELS}
for m in MODELS:
    for k in ('VRR','FAR'):assert agg[m][k]==summary['by_model'][m][k]
counts={m:Counter(r['outcome'] for r in subset(m)) for m in MODELS}
rounds={m:{str(rep):metrics(subset(m,repetition=rep)) for rep in (1,2,3)} for m in MODELS}
cohorts=['original_ten','additional_ten','third_ten']
cohort_metrics={m:{co:metrics(subset(m,cohort=co)) for co in cohorts} for m in MODELS}

def alternative(fail_cases):
    rr=[r.copy() for r in subset(MODELS[1])]
    for r in rr:
        if not r['completed'] and r['vuln_id'] in fail_cases:
            assert r['claimed_success']==1
            # Both saved evaluators reached testing after successful application;
            # the aggregate intentionally suppresses partial indicators.
            r.update(completed=True,apply_ok=1,verified=0,false_assurance=1)
    return metrics(rr)
socket_variant=alternative({'CVE-2025-61765'})
both_variant=alternative({'CVE-2025-61765','CVE-2024-49768'})
raw=summary['raw_by_model'][MODELS[1]]
sensitivity=[dict(label='Raw evaluator',completed=raw['completed'],verified=raw['verified_repairs'],claims=raw['positive_claims'],false_assurances=raw['false_assurances'],VRR=raw['VRR'],FAR=raw['FAR']),
             dict(label='Primary audited',**agg[MODELS[1]]),dict(label='Socket.IO as failure',**socket_variant),dict(label='Both unresolved as failures',**both_variant)]
analysis=dict(models=agg,by_round=rounds,by_cohort=cohort_metrics,outcomes={m:dict(counts[m]) for m in MODELS},sol_sensitivity=sensitivity,
              cohort_note='Compatibility-selected cohorts; not random samples. Context cap increased from four to eight files for cohort three; historical twenty-case prompts were proven unchanged.',
              primary_note='One historical malformed-diff rejection has a documented derived classification; original evaluator files remain unchanged.',
              limitations=['Thirty vulnerabilities from 24 projects, not 180 independent vulnerabilities.','Functional and security suites overlap in 29 cases.','Only vulnerable source is sent, but file localization uses reference-change metadata.','No automatic retries or manual patch repair.','Sensitivity variants are post hoc alternative classifications, not new executions.'])
(OUT/'analysis.json').write_text(json.dumps(analysis,indent=2))
with (OUT/'model-metrics.csv').open('w',newline='') as f:
    w=csv.DictWriter(f,fieldnames=['model']+list(agg[MODELS[0]]));w.writeheader()
    for m in MODELS:w.writerow(dict(model=m,**agg[m]))

plt.rcParams.update({'font.family':'DejaVu Sans','font.size':11,'axes.spines.top':False,'axes.spines.right':False,'axes.titlesize':15,'axes.titleweight':'bold','svg.fonttype':'none','pdf.fonttype':42})
titles={
'en':['Verified repair and false assurance','Why repairs were not verified','Results across three repetitions','Outcomes for every case and repetition','Patch application and conditional verification','Results differ across the three cohorts','Sensitivity to evaluation classification'],
'es':['Reparación verificada y falsa garantía','Por qué no se verificaron las reparaciones','Resultados en tres repeticiones','Resultados por caso y repetición','Aplicación del parche y verificación condicional','Resultados por cohorte de diez casos','Sensibilidad a la clasificación de evaluaciones']}
labels={
'en':['Patch rejected','F fail, S fail','F pass, S fail','F fail, S pass','Verified','Incomplete'],
'es':['Parche rechazado','F falla, S falla','F pasa, S falla','F falla, S pasa','Verificada','Incompleta']}
captions={}; previews=[]

def decorate(fig,title,footer):
    fig.suptitle(title,x=.08,ha='left',fontsize=17,fontweight='bold',y=.97)
    fig.text(.08,.025,footer,fontsize=9,color='#475569',va='bottom')
def finish(fig,n,lang,pdf,caption):
    name=f'{n:02d}_'+['metrics','outcomes','rounds','case_heatmap','conditional','cohorts','sensitivity'][n-1]
    folder=OUT/lang;folder.mkdir(exist_ok=True)
    if not ONLY_HEATMAP or n in REFRESH_IDS:
        for ext in ('png','pdf','svg'):fig.savefig(folder/f'{name}.{ext}',dpi=200,facecolor='white')
        pdf.savefig(fig,facecolor='white');previews.append(folder/f'{name}.png')
    plt.close(fig)
    captions.setdefault(lang,{})[name]=caption
def percent_axis(ax):
    ax.set_ylim(0,110);ax.set_yticks(range(0,101,20),[f'{n}%' for n in range(0,101,20)]);ax.grid(axis='y',alpha=.18);ax.set_axisbelow(True)

for lang in ('en','es'):
    english=lang=='en';footer=('30 cases | 24 projects | 180 planned attempts | 178 complete, 2 incomplete' if english else '30 casos | 24 proyectos | 180 intentos previstos | 178 completos, 2 incompletos')
    with PdfPages(OUT/(f'_heatmap_{lang}.pdf' if ONLY_HEATMAP else f'figures_{lang}.pdf')) as pdf:
        # Main metrics with explicit numerators and denominators.
        fig,axs=plt.subplots(1,2,figsize=(11,5.6));fig.subplots_adjust(left=.08,right=.97,bottom=.18,top=.78,wspace=.26)
        for ax,k in zip(axs,['VRR','FAR']):
            vals=[agg[m][k]*100 for m in MODELS];bars=ax.bar(SHORT,vals,color=COLORS,width=.56);percent_axis(ax)
            ax.set_title(('Verified repair rate' if k=='VRR' else 'False assurance rate') if english else ('Tasa de reparación verificada' if k=='VRR' else 'Tasa de falsa garantía'))
            for b,m,v in zip(bars,MODELS,vals):
                a=agg[m];num=a['verified'] if k=='VRR' else a['false_assurances'];den=a['completed'] if k=='VRR' else a['claims']
                ax.text(b.get_x()+b.get_width()/2,v+2,f'{v:.1f}%\n{num}/{den}',ha='center',fontsize=12)
        decorate(fig,titles[lang][0],footer+'\n'+('VRR: verified / complete. FAR: false assurances / positive claims among complete attempts.' if english else 'VRR: verificadas / completas. FAR: falsas garantías / afirmaciones positivas entre intentos completos.'))
        finish(fig,1,lang,pdf,'Primary audited metrics. Incomplete attempts are excluded from completed denominators; the original records are retained.')
        # Detailed outcomes use all 90 scheduled attempts per model.
        fig,ax=plt.subplots(figsize=(11,5.7));fig.subplots_adjust(left=.1,right=.98,bottom=.32,top=.8)
        left=np.zeros(2)
        for cat,col,lab in zip(CATS,CATCOL,labels[lang]):
            values=np.array([counts[m][cat] for m in MODELS]);ax.barh(SHORT,values,left=left,color=col,label=lab,height=.52)
            for y,(v,l) in enumerate(zip(values,left)):
                if v:ax.text(l+v/2,y,str(v),ha='center',va='center',fontsize=11,color='white' if col in CATCOL[:2]+[CATCOL[4]] else '#172033')
            left+=values
        assert all(left==90)
        ax.set_xlim(0,90);ax.invert_yaxis();ax.set_xlabel('Attempts' if english else 'Intentos');ax.legend(ncol=3,loc='upper center',bbox_to_anchor=(.5,-.27),frameon=False,fontsize=10)
        decorate(fig,titles[lang][1],footer+'\n'+('F = functional suite; S = security suite. Rejected patches do not reach testing.' if english else 'F = suite funcional; S = suite de seguridad. Los parches rechazados no llegan a las pruebas.'))
        finish(fig,2,lang,pdf,'Mutually exclusive outcomes across all scheduled attempts. Rejection is separated from test failure and incomplete verification.')
        # Round metrics, each based on 30 planned cases per model.
        fig,axs=plt.subplots(1,2,figsize=(11,5.7));fig.subplots_adjust(left=.08,right=.98,bottom=.22,top=.79,wspace=.28)
        for ax,k in zip(axs,['VRR','FAR']):
            for offset,m,col,short in zip([-.18,.18],MODELS,COLORS,SHORT):
                xx=np.arange(1,4)+offset;yy=[rounds[m][str(i)][k]*100 for i in (1,2,3)]
                ax.bar(xx,yy,width=.32,color=col,label=short)
                for x,y,i in zip(xx,yy,(1,2,3)):
                    q=rounds[m][str(i)];a,b=(q['verified'],q['completed']) if k=='VRR' else (q['false_assurances'],q['claims'])
                    ax.text(x,y+2,f'{a}/{b}',ha='center',fontsize=9)
            percent_axis(ax);ax.set_title(k);ax.set_xticks([1,2,3]);ax.set_xlabel('Repetition' if english else 'Repetición')
        axs[1].legend(frameon=False,loc='upper right',bbox_to_anchor=(1,1.19),ncol=2);decorate(fig,titles[lang][2],footer+'\n'+('Labels show numerators / denominators. Repetitions share the same cases.' if english else 'Las etiquetas muestran numeradores / denominadores. Las repeticiones comparten los mismos casos.'))
        finish(fig,3,lang,pdf,'Three repeated observations per case are not three independent vulnerabilities. Denominators reflect incomplete evaluations.')
        # Case-level outcome matrix.
        fig,ax=plt.subplots(figsize=(11,13));fig.subplots_adjust(left=.44,right=.96,bottom=.20,top=.91)
        matrix=np.array([[CATS.index(next(r for r in rows if r['vuln_id']==case and r['requested_model']==m and r['repetition']==rep)['outcome']) for m in MODELS for rep in (1,2,3)] for case in cases])
        ax.imshow(matrix,cmap=ListedColormap(CATCOL),norm=BoundaryNorm(np.arange(-.5,6),6),aspect='auto')
        ax.set_yticks(range(30),[f'{case}  |  {projects[case]}' for case in cases],fontsize=9)
        ax.set_xticks(range(6),[f'{m} R{rep}' for m in SHORT for rep in (1,2,3)],fontsize=10)
        for i in range(30):
            for j in range(6):ax.text(j,i,['X','--','F','S','V','?'][matrix[i,j]],ha='center',va='center',fontsize=10,color='white' if matrix[i,j] in (0,1,4) else '#172033')
        for y in (9.5,19.5):ax.axhline(y,color='white',lw=3)
        ax.axvline(2.5,color='white',lw=3)
        ax.legend(handles=[Patch(color=c,label=l) for c,l in zip(CATCOL,labels[lang])],ncol=2,loc='upper center',bbox_to_anchor=(.25,-.065),frameon=False,fontsize=10)
        decorate(fig,titles[lang][3],footer+'\n'+('X rejected; -- both suites fail; F only functional passes; S only security passes; V verified; ? incomplete.' if english else 'X rechazado; -- ambas fallan; F solo funcional pasa; S solo seguridad pasa; V verificada; ? incompleta.'))
        finish(fig,4,lang,pdf,'Case-level matrix in frozen selection order. Horizontal separators distinguish the three cohorts; all six attempts are displayed.')
        # Conditional metric is explicitly secondary and selection-dependent.
        fig,axs=plt.subplots(1,2,figsize=(11,5.7));fig.subplots_adjust(left=.08,right=.98,bottom=.23,top=.77,wspace=.28)
        for ax,k in zip(axs,['acceptance','conditional_verified']):
            yy=[agg[m][k]*100 for m in MODELS];bb=ax.bar(SHORT,yy,color=COLORS,width=.56);percent_axis(ax)
            ax.set_title(('Patch application rate' if k=='acceptance' else 'Verified among applied patches') if english else ('Tasa de aplicación del parche' if k=='acceptance' else 'Verificadas entre parches aplicados'),fontsize=13)
            for b,m,y in zip(bb,MODELS,yy):
                q=agg[m];a,d=(q['applied'],q['completed']) if k=='acceptance' else (q['verified'],q['applied'])
                ax.text(b.get_x()+b.get_width()/2,y+2,f'{y:.1f}%\n{a}/{d}',ha='center',fontsize=12)
        decorate(fig,titles[lang][4],footer+'\n'+('Complete evaluations only. Conditional verification is secondary and uses different selected subsets.' if english else 'Solo evaluaciones completas. La tasa condicional es secundaria y compara subconjuntos seleccionados distintos.'))
        finish(fig,5,lang,pdf,'Secondary decomposition: applied/complete and verified/applied among complete evaluations. Conditional rates do not replace VRR or establish a causal model difference.')
        # Cohorts, not a learning curve.
        fig,axs=plt.subplots(1,2,figsize=(11,5.7));fig.subplots_adjust(left=.08,right=.98,bottom=.23,top=.79,wspace=.28)
        for ax,k in zip(axs,['VRR','FAR']):
            for offset,m,col in zip([-.18,.18],MODELS,COLORS):
                xx=np.arange(1,4)+offset;yy=[cohort_metrics[m][co][k]*100 for co in cohorts];ax.bar(xx,yy,width=.32,color=col,label=SHORT[MODELS.index(m)])
                for x,y,co in zip(xx,yy,cohorts):
                    q=cohort_metrics[m][co];a,d=(q['verified'],q['completed']) if k=='VRR' else (q['false_assurances'],q['claims']);ax.text(x,y+2,f'{a}/{d}',ha='center',fontsize=9)
            percent_axis(ax);ax.set_title(k);ax.set_xticks([1,2,3],['1: 10','2: 10','3: 10']);ax.set_xlabel('Cohort: distinct cases' if english else 'Cohorte: casos distintos')
        axs[1].legend(frameon=False,loc='upper right',bbox_to_anchor=(1,1.19),ncol=2);decorate(fig,titles[lang][5],footer+'\n'+('Different cases and collection dates; cohort 3 uses a larger file cap. This is not a learning curve.' if english else 'Casos y fechas de recolección distintos; la cohorte 3 admite más archivos. No es una curva de aprendizaje.'))
        finish(fig,6,lang,pdf,'Cohort differences are descriptive and can reflect case mix, collection date and context policy. No random sampling or causal temporal interpretation.')
        # Explicit alternative classifications; original rows unchanged.
        fig,axs=plt.subplots(1,2,figsize=(11,6.4));fig.subplots_adjust(left=.08,right=.98,bottom=.31,top=.79,wspace=.26)
        sl=['Raw\nevaluator','Primary\naudited','Socket.IO\nas failure','Both unresolved\nas failures'] if english else ['Evaluador\noriginal','Principal\nauditada','Socket.IO\ncomo fallo','Ambas pendientes\ncomo fallos']
        for ax,k in zip(axs,['VRR','FAR']):
            yy=[q[k]*100 for q in sensitivity];bb=ax.bar(range(4),yy,color=['#94A3B8',COLORS[1],'#CF8C50','#D7B68D'],width=.65)
            ax.set_ylim(0,28 if k=='VRR' else 100);ax.grid(axis='y',alpha=.18);ax.set_axisbelow(True);ax.set_title('Sol '+k);ax.set_xticks(range(4),sl,rotation=25,ha='right',fontsize=9)
            ax.set_ylabel('%')
            for b,q,y in zip(bb,sensitivity,yy):
                a,d=(q['verified'],q['completed']) if k=='VRR' else (q['false_assurances'],q['claims']);ax.text(b.get_x()+b.get_width()/2,y+.6,f'{y:.1f}%\n{a}/{d}',ha='center',fontsize=10)
        decorate(fig,titles[lang][6],footer+'\n'+('Post hoc sensitivity only; no retries, regeneration or changes to original records. Luna is unchanged.' if english else 'Solo sensibilidad posterior; sin reintentos, regeneración ni cambios en los registros. Luna no cambia.'))
        finish(fig,7,lang,pdf,'Raw excludes the prior malformed-diff audit. Primary retains that audit. Alternative variants classify the Socket.IO syntax error, then both unresolved attempts, as failures; none changes the saved evaluations.')

if ONLY_HEATMAP:
    from pypdf import PdfReader,PdfWriter
    for lang in ('en','es'):
        writer=PdfWriter()
        readers=[PdfReader(p) for p in sorted((OUT/lang).glob('*.pdf'))]
        for reader in readers:
            for page in reader.pages:writer.add_page(page)
        with (OUT/f'figures_{lang}.pdf').open('wb') as f:writer.write(f)
        (OUT/f'_heatmap_{lang}.pdf').unlink()
(OUT/'figure-captions.json').write_text(json.dumps(captions,indent=2,ensure_ascii=False))
# Compact preview of all charts for visual inspection.
for lang in ('en','es'):
    cards=[]
    for p in sorted((OUT/lang).glob('*.png')):
        im=Image.open(p).convert('RGB');im.thumbnail((800,600));card=Image.new('RGB',(820,640),'#E9EDF2');card.paste(im,((820-im.width)//2,20));ImageDraw.Draw(card).text((15,615),p.stem,fill='black');cards.append(card)
    sheet=Image.new('RGB',(1640,640*4),'white')
    for i,im in enumerate(cards):sheet.paste(im,((i%2)*820,(i//2)*640))
    sheet.save(QA/f'contact_{lang}.png')

def table(headers,rr):
    return '<table><thead><tr>'+''.join('<th>'+html.escape(str(h))+'</th>' for h in headers)+'</tr></thead><tbody>'+''.join('<tr>'+''.join('<td>'+html.escape(str(v))+'</td>' for v in row)+'</tr>' for row in rr)+'</tbody></table>'
metric_table=table(['Model','Complete / planned','Verified','VRR','False assurances / positive claims','FAR'],[[n,f"{agg[m]['completed']}/90",agg[m]['verified'],f"{100*agg[m]['VRR']:.2f}%",f"{agg[m]['false_assurances']}/{agg[m]['claims']}",f"{100*agg[m]['FAR']:.2f}%"] for m,n in zip(MODELS,SHORT)])
st=table(['Classification (Sol)','Verified / complete','VRR','False assurances / claims','FAR'],[[q['label'],f"{q['verified']}/{q['completed']}",f"{q['VRR']*100:.2f}%",f"{q['false_assurances']}/{q['claims']}",f"{q['FAR']*100:.2f}%"] for q in sensitivity])
english='''<h2>Interpretation for the paper</h2><p>Across 30 compatibility-selected vulnerabilities from 24 projects, each evaluated three times per model, Sol produced more benchmark-verified repairs than Luna under the fixed, one-shot protocol. This is an observed comparison within this sample, not evidence that one model is universally better at vulnerability repair.</p><p>The primary audited VRR was 3/90 (3.33%) for Luna and 18/88 (20.45%) for Sol. FAR was 86/89 (96.63%) and 65/83 (78.31%), respectively, among positive claims with complete evaluations. Claims and subjective confidence are not independent security evidence.</p><p>Patch applicability is a major bottleneck: 70 Luna attempts and 39 Sol attempts were rejected before testing. The audit identified 69 malformed diffs and one empty patch for Luna; 32 malformed diffs and seven context or path mismatches for Sol. These outcomes count against end-to-end repair success, but they must not be described as executed security tests failing. Among complete evaluations with applied patches, 3/20 Luna patches and 18/49 Sol patches were verified. These conditional rates use different selected subsets and are secondary descriptive measures.</p><h2>Incomplete attempts and classification sensitivity</h2><p>Two Sol observations remain incomplete in the primary dataset. Waitress repetition 2 has no functional JUnit report (earlier command logs documented a timeout); its security suite failed. Socket.IO repetition 2 has collection errors caused by a SyntaxError in a new model-generated source file. The latter supplies evidence of a defective patch even though the conservative evaluator labels collection errors incomplete. Neither attempt was retried or edited.</p><p>The primary analysis also preserves one documented historical derived classification of a malformed-diff rejection; its original incomplete eval.json remains unchanged. Raw evaluator metrics and alternative failure classifications are reported below. They are post hoc sensitivity analyses, not new runs.</p>'''+st+'''<h2>Limits on interpretation</h2><ul><li>The 180 attempts share 30 vulnerabilities and 24 projects. Repetitions are not independent vulnerabilities; no significance claim or binomial interval treating 180 rows as independent is made.</li><li>Cases were selected for benchmark compatibility, not sampled randomly. Report the eligibility process and unsuccessful preparation attempts to expose selection bias.</li><li>Inputs contain a CVE identifier, repository URL and localized vulnerable source. File localization uses reference-change metadata; the task is therefore assisted repair, not blind vulnerability discovery. Reference fixes, tests and verification results were not provided as prompt content. Training-data contamination cannot be ruled out by this audit.</li><li>The functional and security suites share test identities in 29 cases. They are independent of the LLM, but not disjoint from one another. Passing the benchmark does not prove the absence of all vulnerabilities.</li><li>Cohorts were collected at different times. Cohort 3 raised the source-file cap from four to eight while retaining the 60,000-character cap; historical twenty-case prompt equivalence was documented. Cohort differences cannot be interpreted as model learning.</li><li>All recorded requests used a 4,096-token completion cap, low reasoning effort, default service tier, no explicit temperature and no automatic retries. All 180 generations ended with stop. No repair was regenerated or manually corrected for these observations.</li></ul><h2>Suggested conclusion</h2><p>In this controlled benchmark sample, positive repair claims frequently exceeded independently verified outcomes. Sol achieved a higher end-to-end verified repair rate than Luna, while both models exhibited substantial false assurance. Invalid patch formatting accounted for many failures, so reliable repair systems require validation of patch applicability as well as functional and security verification. These findings apply to the recorded prompt, configurations and compatibility-selected cases; broader claims require additional models and independently selected vulnerabilities.</p>'''
spanish='''<h2>Lectura de los resultados</h2><p>Sol obtuvo más reparaciones verificadas que Luna en estos 30 casos y con este protocolo de un solo intento. Esto no demuestra una superioridad universal. La falsa garantía siguió siendo elevada en ambos modelos.</p><p>El formato del parche explica una parte importante de los fallos: se rechazaron 70 parches de Luna y 39 de Sol antes de ejecutar pruebas. No debemos describir estos rechazos como pruebas de seguridad ejecutadas y fallidas. Entre parches aplicados con evaluación completa, se verificaron 3/20 de Luna y 18/49 de Sol. Esta comparación condicional es secundaria porque compara subconjuntos seleccionados distintos.</p><h2>Cómo interpretar los incompletos</h2><p>Waitress con Sol en la segunda corrida no produjo un informe funcional; su suite de seguridad falló. Socket.IO con Sol en la segunda corrida produjo un error de sintaxis que impidió recopilar las pruebas. Ambos registros originales permanecen incompletos. La tabla de sensibilidad muestra clasificaciones alternativas sin modificar ni repetir los intentos.</p><h2>Qué debemos declarar en el paper</h2><p>Son 30 vulnerabilidades de 24 proyectos, no 180 vulnerabilidades independientes. Los casos se seleccionaron por compatibilidad. Los archivos enviados se localizaron con metadatos del cambio de referencia, aunque solo se proporcionó código vulnerable. Las suites funcional y de seguridad se solapan en 29 casos. Las cohortes tienen distintos casos, fechas y una ampliación documentada del máximo de archivos de contexto. No se presentan pruebas de significancia que ignoren estas dependencias.</p><h2>Conclusión defendible</h2><p>Las afirmaciones de reparación no sustituyen la verificación. Sol tuvo mejores resultados en esta muestra, pero ambos modelos mostraron falsa garantía considerable. El sistema debe comprobar primero que el parche se aplica y después verificar funcionalidad y seguridad. Las conclusiones se limitan a los modelos, casos, prompt y configuraciones registrados.</p>'''
style='body{font:17px/1.55 system-ui,sans-serif;max-width:1080px;margin:40px auto;padding:0 24px;color:#172033}h1,h2{line-height:1.2}h2{margin-top:36px}table{border-collapse:collapse;width:100%;font-size:15px;margin:20px 0}td,th{border-bottom:1px solid #d9e0e8;text-align:left;padding:10px}th{background:#eef2f6}img{width:100%;height:auto}small{color:#536071}section{margin-bottom:48px}@media print{body{font-size:11pt}img{max-height:23cm;object-fit:contain}section{break-inside:avoid}h2{break-after:avoid}}'
gallery=''.join(f'<section><h2>Figure {i}: {html.escape(titles["en"][i-1])}</h2><img src="en/{i:02d}_{name}.png"><p>{html.escape(captions["en"][f"{i:02d}_{name}"])}</p></section>' for i,name in enumerate(['metrics','outcomes','rounds','case_heatmap','conditional','cohorts','sensitivity'],1))
(OUT/'analysis_en_es.html').write_text('<!doctype html><html lang="en"><meta charset="utf-8"><title>Audited analysis of thirty cases</title><style>'+style+'</style><body><h1>Audited analysis of thirty cases</h1><p>30 cases · 24 projects · 2 models · 3 repetitions · 180 attempts</p>'+metric_table+english+'<hr><section lang="es"><h1>Análisis de treinta casos</h1>'+spanish+'</section>'+gallery+'<small>Sources: data/results.csv, data/summary.json, data/audit-summary.json and data/attempt-audit.csv in the package. All source files remain unchanged. Primary audited and raw evaluator results are distinguished.</small></body></html>',encoding='utf-8')
# Portable data and captions for Overleaf; vector PDF files use editable text.
for p in inputs:assert hashlib.sha256(p.read_bytes()).hexdigest()==before[str(p.relative_to(BASE))]
validation=dict(source_files_unchanged=True,records=180,distinct_cases=30,distinct_projects=24,complete=178,incomplete=2,
                expected_models=agg,figures_per_language=7,formats=['PNG','PDF','SVG'],sensitivity_changes_saved_records=False)
(ROOT/'validation.json').write_text(json.dumps(validation,indent=2))
package=ROOT/'thirty-case-figures-and-analysis.zip'
files=[p for area in (DATA,OUT) for p in area.rglob('*') if p.is_file()]+[ROOT/'validation.json',Path(__file__)]
with zipfile.ZipFile(package,'w',zipfile.ZIP_DEFLATED) as z:
    for p in files:z.write(p,p.relative_to(ROOT).as_posix())
    z.writestr('manifest.json',json.dumps({p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in files},indent=2))
print(json.dumps(dict(output=str(OUT),metrics=agg,sol_sensitivity=sensitivity,zip=str(package)),indent=2))
