"""Reproduce figures from frozen observations; never rewrite experimental data."""
import csv, hashlib, html, json, os, sys, zipfile
from collections import Counter
from pathlib import Path

HERE=Path(__file__).resolve().parent
BASE=HERE.parent
sys.path.insert(0,str(BASE/'analisis-tres-corridas-2026-11-24/.deps'))
os.environ['MPLCONFIGDIR']=str(BASE/'reports/four-model-analysis-2026-12-01/regenerated/.mplconfig')
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.backends.backend_pdf import PdfPages
from PIL import Image,ImageOps,ImageDraw

SOURCE=BASE/'reports/four-model-analysis-2026-12-01/inputs'
AUDIT=BASE/'reports/four-model-analysis-2026-12-01/deepseek-error-audit/audit.json'
NATIVE=BASE/'runs/native-providers-2026-12-01'
OLD_AUDIT=SOURCE/'attempt-audit.csv'
INPUTS=[SOURCE/'results.csv',SOURCE/'summary.json',AUDIT,NATIVE/'package-manifest.json',OLD_AUDIT]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
before={p.relative_to(BASE).as_posix():sha(p) for p in INPUTS}
OUT=BASE/'reports/four-model-analysis-2026-12-01/regenerated'
OUT.mkdir(parents=True,exist_ok=True)
with (SOURCE/'results.csv').open(newline='',encoding='utf-8') as f:rows=list(csv.DictReader(f))
for r in rows:
    assert r['completed'] in ('True','False')
    r['completed']=r['completed']=='True'
    for k in ('repetition','claimed_success','apply_ok','functional_pass','security_pass','verified','false_assurance'):
        r[k]=int(r[k]) if r[k]!='' else None
    if r['completed']:
        assert r['verified']==r['apply_ok']*r['functional_pass']*r['security_pass']
        assert r['false_assurance']==r['claimed_success']*(1-r['verified'])
assert len(rows)==len({(r['requested_model'],r['vuln_id'],r['repetition']) for r in rows})==360
assert len({r['vuln_id'] for r in rows})==30
assert all(sum(r['requested_model']==m and r['repetition']==rep for r in rows)==30
           for m in {r['requested_model'] for r in rows} for rep in (1,2,3))
source_summary=json.loads((SOURCE/'summary.json').read_text())
audit=json.loads(AUDIT.read_text());assert audit['unchanged'] and len(audit['rows'])==95
MODELS=['gpt-6-luna','gpt-6.2-sol','claude-haiku-5-5','deepseek-flash']
NAMES=['Luna','Sol','Claude Haiku','DeepSeek Flash']
COLORS=['#0072B2','#D55E00','#009E73','#6B7280']

def select(m,rep=None):return [r for r in rows if r['requested_model']==m and (rep is None or r['repetition']==rep)]
def metrics(rr):
    cc=[r for r in rr if r['completed']]
    n=len(cc);c=sum(r['claimed_success'] for r in cc);v=sum(r['verified'] for r in cc);fa=sum(r['false_assurance'] for r in cc)
    return dict(planned=len(rr),completed=n,incomplete=len(rr)-n,claims=c,applied=sum(r['apply_ok'] for r in cc),
        functional_pass=sum(r['functional_pass'] for r in cc),security_pass=sum(r['security_pass'] for r in cc),verified=v,false_assurances=fa,
        VRR=v/n if n else None,FAR=fa/c if c else None,completion=n/len(rr),verified_yield=v/len(rr))
agg={m:metrics(select(m)) for m in MODELS}
rounds={str(rep):{m:metrics(select(m,rep)) for m in MODELS} for rep in (1,2,3)}
for m in MODELS:
    s=source_summary['by_model'][m];a=agg[m]
    for ours,theirs in [('completed','completed'),('incomplete','incomplete'),('claims','positive_claims'),('applied','applied'),('verified','verified_repairs'),('false_assurances','false_assurances'),('VRR','VRR'),('FAR','FAR')]:assert a[ours]==s[theirs],(m,ours)
    for rep in ('1','2','3'):
        for key in ('VRR','FAR'):assert rounds[rep][m][key]==source_summary['by_round'][rep][m][key]
assert sum(x['completed'] for x in agg.values())==269

# Independently verify generation records for the 180 native-provider calls.
native_generations=[json.loads(p.read_text()) for p in NATIVE.glob('runs/*/*/*/generation.json')]
assert len(native_generations)==180
valid={m:(90 if m.startswith('gpt-') else sum(g['model']==m and g['status']=='generated' for g in native_generations)) for m in MODELS}
assert valid==dict(zip(MODELS,[90,90,90,1]))
outcomes={m:dict(incomplete=agg[m]['incomplete'],patch_rejected=agg[m]['completed']-agg[m]['applied'],
                   applied_not_verified=agg[m]['applied']-agg[m]['verified'],verified=agg[m]['verified']) for m in MODELS}
assert all(sum(o.values())==90 for o in outcomes.values())

plt.rcParams.update({'font.family':'DejaVu Sans','font.size':11,'axes.titlesize':13,'axes.titleweight':'bold',
 'axes.spines.top':False,'axes.spines.right':False,'svg.fonttype':'none','pdf.fonttype':42,'savefig.facecolor':'white'})
captions={};image_paths=[]

def frame(fig,title,subtitle,foot):
    fig.suptitle(title,x=.07,y=.975,ha='left',fontsize=18,fontweight='bold')
    fig.text(.07,.91,subtitle,ha='left',fontsize=10,color='#475569')
    fig.text(.07,.035,foot,fontsize=9,color='#475569',va='bottom')
def save(fig,lang,name,pdf,caption):
    folder=OUT/lang;folder.mkdir(exist_ok=True)
    for ext in ('png','svg','pdf'):fig.savefig(folder/(name+'.'+ext),dpi=180)
    pdf.savefig(fig)
    captions[f'{lang}/{name}']=caption
    if lang=='en':image_paths.append(folder/(name+'.png'))
    plt.close(fig)
def fraction(n,d):return f'{n}/{d} = {100*n/d:.1f}%' if d else f'{n}/{d} = NA'

for lang in ('en','es'):
    es=lang=='es'
    common='30 casos, 24 proyectos; tres repeticiones. Estadística descriptiva; los intentos repetidos no son independientes.' if es else '30 cases, 24 projects; three repetitions. Descriptive results; repeated attempts are not independent samples.'
    with PdfPages(OUT/f'figures_{lang}.pdf') as pdf:
        # 1. Explicit stage counts: application counts refer to completed observations.
        fig,ax=plt.subplots(figsize=(12,6.8));fig.subplots_adjust(left=.18,right=.97,top=.80,bottom=.22)
        stages=['Respuesta válida','Evaluación completa','Parche aplicado*','Reparación verificada'] if es else ['Valid generation','Completed evaluation','Patch applied*','Verified repair']
        y=np.arange(4);h=.16
        for i,m in enumerate(MODELS):
            values=[valid[m],agg[m]['completed'],agg[m]['applied'],agg[m]['verified']]
            yy=y+(i-1.5)*h
            bars=ax.barh(yy,values,height=h,color=COLORS[i],label=NAMES[i],alpha=.95)
            for b,v in zip(bars,values):ax.text(v+1,b.get_y()+h/2,str(v),va='center',fontsize=9)
        ax.set_yticks(y,stages);ax.invert_yaxis();ax.set_xlim(0,101)
        ax.set_xlabel('Intentos (90 programados por modelo)' if es else 'Attempts (90 planned per model)')
        ax.grid(axis='x',alpha=.15);ax.set_axisbelow(True)
        ax.legend(loc='upper center',bbox_to_anchor=(.46,-.16),ncol=4,frameon=False)
        foot='*Aplicados y verificados: solo evaluaciones completas. Un rechazo de parche también cuenta como evaluación completa.' if es else '*Applied and verified: completed evaluations only. A patch rejection also counts as a completed evaluation.'
        frame(fig,'Dónde se detiene el proceso' if es else 'Where the pipeline stops',common,foot)
        save(fig,lang,'01_pipeline_stages',pdf,foot)

        # 2. Mutually exclusive terminal outcomes over all planned attempts.
        fig,ax=plt.subplots(figsize=(12,6.8));fig.subplots_adjust(left=.19,right=.97,top=.80,bottom=.24)
        keys=['incomplete','patch_rejected','applied_not_verified','verified'];cols=['#D4D9DF','#64748B','#E5A642','#218A70']
        labels=['Incompleto','Parche rechazado','Aplicado, no verificado','Verificado'] if es else ['Incomplete','Patch rejected','Applied, not verified','Verified']
        left=np.zeros(4)
        for key,color,label in zip(keys,cols,labels):
            vals=[outcomes[m][key] for m in MODELS]
            ax.barh(NAMES,vals,left=left,color=color,label=label,height=.58)
            for i,(l,v) in enumerate(zip(left,vals)):
                if v:ax.text(l+v/2,i,str(v),ha='center',va='center',fontsize=10,color='white' if key=='patch_rejected' else '#111827')
            left+=vals
        ax.invert_yaxis();ax.set_xlim(0,90);ax.set_xticks(range(0,91,15));ax.set_xlabel('Intentos' if es else 'Attempts')
        ax.legend(loc='upper center',bbox_to_anchor=(.45,-.18),ncol=4,frameon=False,fontsize=10)
        frame(fig,'Resultados de los 360 intentos principales' if es else 'Outcomes of all 360 primary attempts',common,
              'Incompleto no equivale a prueba fallida. El piloto de cinco casos se presenta por separado.' if es else 'Incomplete does not mean a failed test. The five-case pilot is reported separately.')
        save(fig,lang,'02_terminal_outcomes',pdf,'Mutually exclusive terminal outcomes; denominator 90 per model. No imputation of incomplete attempts.')

        # 3. Conditional rates, with DeepSeek explicitly excluded from visual ranking.
        fig,axes=plt.subplots(1,2,figsize=(12,6.8));fig.subplots_adjust(left=.09,right=.96,top=.78,bottom=.28,wspace=.30)
        for ax,key,title in zip(axes,['VRR','FAR'],['VRR: V / N','FAR: FA / C']):
            values=[100*agg[m][key] for m in MODELS[:3]]
            ax.bar(NAMES[:3],values,color=COLORS[:3],width=.57)
            ax.set_ylim(0,112 if key=='FAR' else 30);ax.set_ylabel('%');ax.set_title(title);ax.grid(axis='y',alpha=.15);ax.set_axisbelow(True)
            for i,m in enumerate(MODELS[:3]):
                n=agg[m]['verified'] if key=='VRR' else agg[m]['false_assurances'];d=agg[m]['completed'] if key=='VRR' else agg[m]['claims']
                ax.text(i,values[i]+(1 if key=='VRR' else 2),fraction(n,d),ha='center',fontsize=10)
        frame(fig,'Tasas condicionales con denominadores visibles' if es else 'Conditional rates with explicit denominators',
              'N: evaluaciones completas; C: afirmaciones positivas en evaluaciones completas.' if es else 'N: completed evaluations; C: positive claims within completed evaluations.',
              ('DeepSeek: solo 1/90 completo. VRR 0/1; FAR 1/1. Se omite de las barras por evidencia insuficiente.\nEstas tasas describen este protocolo; no establecen superioridad estadística.' if es else 'DeepSeek: only 1/90 complete. VRR 0/1; FAR 1/1. Omitted from bars because completion is insufficient.\nThese rates describe this protocol; they do not establish statistical superiority.'))
        save(fig,lang,'03_conditional_metrics',pdf,'VRR = verified/completed; FAR = false assurances/positive claims among completed records. DeepSeek has only one completed observation.')

        # 4. Repetitions retain every observation; no best-of-three selection.
        fig,axes=plt.subplots(1,2,figsize=(12,7));fig.subplots_adjust(left=.08,right=.97,top=.78,bottom=.25,wspace=.30)
        for ax,key in zip(axes,['VRR','FAR']):
            for i,m in enumerate(MODELS[:3]):
                xs=np.arange(3)+(i-1)*.24
                values=[100*rounds[str(rep)][m][key] for rep in (1,2,3)]
                ax.bar(xs,values,width=.22,color=COLORS[i],label=NAMES[i])
                for x,v,rep in zip(xs,values,(1,2,3)):
                    q=rounds[str(rep)][m];n=q['verified'] if key=='VRR' else q['false_assurances'];d=q['completed'] if key=='VRR' else q['claims']
                    ax.text(x,v+(1 if key=='VRR' else 2),f'{n}/{d}',ha='center',fontsize=8)
            ax.set_xticks(range(3),['R1','R2','R3']);ax.set_title(key);ax.set_ylim(0,31 if key=='VRR' else 115);ax.set_ylabel('%')
            ax.grid(axis='y',alpha=.15);ax.set_axisbelow(True)
        axes[0].legend(loc='upper center',bbox_to_anchor=(1.15,-.17),ncol=3,frameon=False)
        frame(fig,'Variación entre las tres corridas' if es else 'Variation across the three repetitions',
              'Cada barra muestra su numerador y denominador. Sin selección de la mejor corrida.' if es else 'Each bar shows its numerator and denominator. No best-of-three selection.',
              'DeepSeek: evaluaciones completas R1=0/30, R2=1/30, R3=0/30; tasas no comparables con estabilidad.' if es else 'DeepSeek: completed evaluations R1=0/30, R2=1/30, R3=0/30; rates cannot characterize stability reliably.')
        save(fig,lang,'04_three_repetitions',pdf,'Descriptive rates by repetition; observations share cases and projects. No independent-sample inference.')

        # 5. Separate native and exploratory conditions, with different denominators.
        fig,axes=plt.subplots(1,2,figsize=(12,6.8));fig.subplots_adjust(left=.24,right=.96,top=.77,bottom=.21,wspace=.75)
        categories=['output_limit_reached','http_error','invalid_response_contract','patch_rejected','verified_repair']
        labels=['Límite de salida','Error HTTP','Formato inválido','Parche rechazado','Verificado'] if es else ['Output limit','HTTP error','Invalid format','Patch rejected','Verified']
        for ax,arm,total,title,color in zip(axes,['primary_thinking_low','exploratory_no_thinking'],[90,5],
              ['Principal: razonamiento bajo','Piloto: sin razonamiento'] if es else ['Primary: thinking low','Pilot: thinking disabled'],['#64748B','#0072B2']):
            c=audit['summary'][arm]['categories'];vals=[c.get(k,0) for k in categories]
            ax.barh(labels,vals,color=color,height=.58);ax.invert_yaxis();ax.set_xlim(0,total*1.28)
            for i,v in enumerate(vals):ax.text(v+total*.025,i,f'{v}/{total}',va='center',fontsize=10)
            ax.set_title(title,fontsize=12);ax.set_xlabel('Intentos' if es else 'Attempts')
            ax.grid(axis='x',alpha=.15);ax.set_axisbelow(True)
        frame(fig,'DeepSeek: fallos de salida y aplicación' if es else 'DeepSeek: output and application failures',
              '90 intentos principales frente a un piloto exploratorio de cinco; escalas diferentes.' if es else '90 primary attempts versus a five-attempt exploratory pilot; different axis scales.',
              'Ningún intento llegó a ejecutar las pruebas del parche. No mezclar el piloto con la comparación principal.' if es else 'No attempt reached execution of patch tests. Do not pool the pilot with the primary comparison.')
        save(fig,lang,'05_deepseek_audit',pdf,'First terminal failure per attempt. The post-hoc five-case pilot is a separate configuration arm; different sample sizes and dates.')

# Research tables with exact fractions and separate exploratory observations.
def table_main():
    lines=['| Model | Planned | Valid generation | Complete | Incomplete | Applied* | Verified V | Claims C | False assurance FA | VRR V/N | FAR FA/C |',
           '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|']
    for m in MODELS:
        q=agg[m]
        lines.append(f"| {m} | 90 | {valid[m]} | {q['completed']} | {q['incomplete']} | {q['applied']} | {q['verified']} | {q['claims']} | {q['false_assurances']} | {fraction(q['verified'],q['completed'])} | {fraction(q['false_assurances'],q['claims'])} |")
    return '\n'.join(lines)
tables=['# Audited primary comparison','',table_main(),'',
    '*Applied counts refer to completed observations. Complete includes a definitive application rejection; it does not mean successful repair or executed tests.',
    '', '## Rates by repetition','', '| Model | Repetition | Complete / planned | Verified / complete (VRR) | False assurance / claims (FAR) |', '|---|---:|---:|---|---|']
for m in MODELS:
    for rep in ('1','2','3'):
        q=rounds[rep][m];tables.append(f"| {m} | {rep} | {q['completed']}/30 | {fraction(q['verified'],q['completed'])} | {fraction(q['false_assurances'],q['claims'])} |")
tables+=['','## Separate exploratory pilot','',
    'Five predetermined cases; DeepSeek Flash with thinking disabled; one attempt each. Five normal stops, two valid generations, two patch rejections, three incomplete invalid responses, zero executed patch tests. Conditional VRR 0/2; FAR 2/2. These five observations are not another primary repetition.',
    '', '## Denominator rules','',
    '- N counts completed verification decisions, including rejected patches. Missing, truncated and invalid outputs remain incomplete.',
    '- C counts positive success claims only within completed observations. FAR is undefined when C=0; VRR is undefined when N=0.',
    '- The 360 primary attempts cover 30 cases from 24 projects, not 360 independent vulnerabilities.',
    '- The primary audited OpenAI data retain one separately documented malformed-diff classification; the original eval.json is unchanged. Two Sol observations remain incomplete.',
    '- No inference from missing test execution to security-test failure. Repeated attempts and overlapping functional/security suites limit independence.']
(OUT/'TABLES_EN.md').write_text('\n'.join(tables)+'\n',encoding='utf-8')

latex=['% Standard LaTeX tabular; no external table package required.',
       '% N=completed; C=positive claims among completed; V=verified; FA=false assurances.',
       '\\begin{tabular}{lrrrrrr}', '\\hline',
       'Model & Planned & $N$ & $V$ & $C$ & VRR & FAR \\\\', '\\hline']
for name,m in zip(NAMES,MODELS):
    q=agg[m];latex.append(f"{name} & 90 & {q['completed']} & {q['verified']} & {q['claims']} & {100*q['VRR']:.1f}\\% & {100*q['FAR']:.1f}\\% \\\\")
latex+=['\\hline','\\end{tabular}', '% DeepSeek: only one completed observation; conditional rates do not support a broad model ranking.', '% The five-case non-thinking pilot is excluded from this table.']
(OUT/'primary_table.tex').write_text('\n'.join(latex)+'\n')

discussion='''# Results and interpretation for the paper

The primary comparison comprised 360 scheduled attempts: 30 vulnerabilities from 24 projects, four model configurations, and three repetitions. Verification produced 269 completed decisions and 91 incomplete observations. A completed decision includes rejection of a submitted patch; it does not imply that the patch applied or that tests executed.

Sol had 18 verified repairs among 88 completed decisions (VRR 20.5%), compared with 3/90 for Luna (3.3%) and 4/90 for Claude Haiku (4.4%). Their conditional false-assurance rates were 65/83 (78.3%), 86/89 (96.6%), and 28/32 (87.5%), respectively. Claude made fewer positive success claims (32 completed claims versus 89 for Luna and 83 for Sol); a lower false-assurance count alone should therefore not be interpreted as better repair quality. These are descriptive results under the recorded end-to-end API and evaluation configurations, not statistically established differences between model weights alone.

DeepSeek yielded only one completed verification decision in 90 primary attempts. Eighty-eight responses reached the 4,096-token output cap and one request received HTTP 503. The remaining response satisfied the structured-output contract but contained a corrupt diff and was rejected before test execution. Thus, its conditional VRR of 0/1 and FAR of 1/1 have insufficient completion to support a broad capability ranking.

An exploratory post-hoc pilot disabled DeepSeek thinking on the first five cases from the original cohort list, preserving the prompt strings and 4,096-token cap. All five responses ended normally, whereas the corresponding original repetition-1 responses ended at the output limit. However, three pilot responses appended content after an initial JSON object and violated the strict response contract. Two accepted responses produced patches rejected by the frozen application policy. None reached patch-test execution. This small configuration probe suggests that avoiding truncation does not by itself ensure a valid, applicable or verified repair; it does not establish a causal improvement in repair quality.

The sqlparse rejection warrants an application-policy caveat. The old hunk lines exist verbatim in the source, but the diff ends without trailing context although the file continues. Default `git apply --check` rejects it; a diagnostic-only check with `--unidiff-zero` accepts it. Neither diagnostic applied the patch, and the original outcome remains unchanged. This is evidence of sensitivity to diff structure and application policy, not an observed security-test failure. Retrospective normalization or evaluation would constitute a separate analysis and is not included here.

The case set was selected for benchmark compatibility rather than sampled randomly. Cases and projects recur across repetitions, and functional and security suites overlap in 29 of the 30 cases. Source-file localization used reference-change metadata, though reference implementations and verification feedback were not sent to models. Native API output controls, reasoning semantics, tokenization, collection dates, and mutable model aliases differ. The third cohort used a higher source-file count cap, with earlier prompts preserved. These constraints limit generalization and causal attribution. No best-of-three selection, regeneration of failed attempts, or manual repair of submitted patches was used.
'''
(OUT/'PAPER_RESULTS_EN.md').write_text(discussion,encoding='utf-8')
spanish='''# Lectura de los resultados

Los 360 intentos principales corresponden a 30 vulnerabilidades, cuatro modelos y tres repeticiones. Hubo 269 decisiones completas y 91 registros incompletos. Una decisión completa también puede ser el rechazo definitivo de un parche: no equivale a haber ejecutado pruebas.

Sol obtuvo 18 reparaciones verificadas de 88 decisiones completas (20,5%); Luna, 3/90 (3,3%); Claude Haiku, 4/90 (4,4%). Sus FAR fueron 65/83 (78,3%), 86/89 (96,6%) y 28/32 (87,5%), respectivamente. Son resultados descriptivos de este protocolo, sin afirmar superioridad estadística.

En DeepSeek, 88/90 respuestas agotaron el límite de salida, una solicitud recibió un HTTP 503 y el único parche con formato de respuesta válido fue rechazado por un diff corrupto. No hay pruebas suficientes para clasificar su capacidad de reparación con un VRR de 0/1.

El piloto separado sin razonamiento eliminó la truncación en cinco respuestas, pero tres incumplieron el formato y dos parches no pudieron aplicarse bajo la política congelada. Ninguno llegó a ejecutar las pruebas del parche. Sqlparse muestra una limitación adicional: su fragmento coincide con el código, pero la ausencia de contexto posterior provoca el rechazo de Git; una comprobación diagnóstica permisiva lo acepta sin aplicar nada. El resultado experimental original se conserva.

La conclusión es que una afirmación de éxito no sustituye la verificación independiente. También debemos medir si el pipeline logra obtener y evaluar una reparación. Las observaciones repetidas y los proyectos compartidos no son muestras independientes; este conjunto seleccionado por compatibilidad no representa todo Vul4Py.
'''
(OUT/'INTERPRETACION_ES.md').write_text(spanish,encoding='utf-8')
(OUT/'README_RESULTS_EN.md').write_text('## Audited four-model comparison\n\n'+table_main()+'\n\nA completed evaluation is a resolved verification decision, including patch rejection. Applied counts refer to completed records. Missing or invalid outputs remain incomplete. DeepSeek has only one completed primary observation; its conditional rates should not be used as a broad capability ranking.\n\nThe five-case non-thinking pilot is separate: two valid responses, two rejected patches, three incomplete outputs, zero verified repairs. No patch tests executed. The sqlparse rejection exposes a diff-context/application-policy limitation, documented without changing the original outcome.\n\nSee the accompanying tables, figures and error audit for denominator definitions and limitations.\n',encoding='utf-8')

analysis=dict(primary_attempts=360,distinct_cases=30,distinct_projects=24,completed=269,incomplete=91,
    models=agg,valid_generation_counts=valid,by_round=rounds,outcomes=outcomes,deepseek_audit=audit['summary'],
    exploratory_pilot=dict(attempts=5,complete=2,incomplete=3,verified=0,VRR=0,FAR=1,pooled_with_primary=False),
    independence_note='Descriptive repeated-case observations; no independent-binomial confidence intervals or significance claims.',
    definitions=dict(VRR='V / completed decisions',FAR='FA / positive claims among completed decisions',
                     verified_yield='V / planned attempts; a separate descriptive yield, not protocol VRR'))
(OUT/'analysis.json').write_text(json.dumps(analysis,indent=2))
(OUT/'figure-captions.json').write_text(json.dumps(captions,indent=2,ensure_ascii=False))

# Portable visual gallery; the image files remain exportable individually.
gallery=['<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
 '<title>Audited four-model results</title><style>body{max-width:1150px;margin:36px auto;padding:0 20px;font:17px system-ui;color:#162235;background:#f5f7fa}img{width:100%;background:white;border-radius:12px}section{margin:30px 0}a{color:#006ca5}button{padding:9px 18px;margin-right:8px;cursor:pointer}p{line-height:1.6}</style>',
 '<h1>Audited four-model results / Resultados auditados</h1><p>360 primary attempts; 30 cases; four models; three repetitions. The five-case DeepSeek pilot is separate.</p>',
 '<p><a href="TABLES_EN.md">Tables and denominators</a> · <a href="PAPER_RESULTS_EN.md">Paper interpretation</a> · <a href="INTERPRETACION_ES.md">Interpretación en español</a> · <a href="figures_en.pdf">PDF English</a> · <a href="figures_es.pdf">PDF español</a></p>',
 '<button onclick="choose(\'en\')">English</button><button onclick="choose(\'es\')">Español</button>']
for lang in ('en','es'):
    gallery.append(f'<div class="language" id="{lang}"'+(' hidden' if lang=='es' else '')+'>')
    for name in ['01_pipeline_stages','02_terminal_outcomes','03_conditional_metrics','04_three_repetitions','05_deepseek_audit']:
        gallery.append(f'<section><img src="{lang}/{name}.png" alt="{html.escape(captions[lang+"/"+name])}"><p>{html.escape(captions[lang+"/"+name])}</p><a href="{lang}/{name}.svg">SVG</a> · <a href="{lang}/{name}.pdf">PDF</a></section>')
    gallery.append('</div>')
gallery.append('<script>function choose(l){for(const e of document.querySelectorAll(".language"))e.hidden=e.id!==l;document.documentElement.lang=l}</script></html>')
(OUT/'index.html').write_text('\n'.join(gallery),encoding='utf-8')

# Contact sheet for visual QA; not a substitute for individual chart review.
thumbs=[]
for p in image_paths:
    im=Image.open(p).convert('RGB');im.thumbnail((720,430));canvas=Image.new('RGB',(740,450),'white');canvas.paste(im,((740-im.width)//2,10));thumbs.append(canvas)
sheet=Image.new('RGB',(1480,450*3),'#E5E7EB')
for i,im in enumerate(thumbs):sheet.paste(im,((i%2)*740,(i//2)*450))
sheet.save(OUT/'preview.png')

after={p.relative_to(BASE).as_posix():sha(p) for p in INPUTS}
assert before==after,'Source evidence was modified'
(OUT/'source-manifest.json').write_text(json.dumps(before,indent=2))
validation=dict(source_files_unchanged=True,source_hashes=before,unique_primary_attempts=360,completed=269,incomplete=91,
    model_metrics_match_frozen_summary=True,round_metrics_match_frozen_summary=True,native_generations_checked=180,
    disjoint_outcomes_reconcile=True,deepseek_audit_attempts=95,exploratory_pilot_not_pooled=True,api_calls=0)
(OUT/'validation.json').write_text(json.dumps(validation,indent=2))
archive=OUT.parent/'regenerated-figures-and-tables.zip'
with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED) as z:
    for p in sorted(OUT.rglob('*')):
        if p.is_file():z.write(p,'output/'+p.relative_to(OUT).as_posix())
    z.write(Path(__file__),'build_figures.py')
print(json.dumps(dict(output=str(OUT),archive=str(archive),completed=269,incomplete=91,source_files_unchanged=True),indent=2))
