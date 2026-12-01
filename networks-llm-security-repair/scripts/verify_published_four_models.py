"""Offline verification of 360 primary attempts and the separate five-case pilot.

No provider access, benchmark execution or evidence writes. The previous release
also pinned README.md; its exact archived README is checked at that single path.
"""
import csv, hashlib, json, sys
from collections import Counter
from pathlib import Path

PROJECT=Path(__file__).resolve().parent.parent
REPORT=PROJECT/'reports/four-model-analysis-2026-12-01'
NATIVE=PROJECT/'runs/native-providers-2026-12-01'
PILOT=PROJECT/'runs/deepseek-no-thinking-pilot-2026-12-01'
OLD=PROJECT/'reports/paper-thirty-cases-2026-11-30'
sys.path.insert(0,str(NATIVE/'scripts'))
from aggregate_results import observation
from repair_common import validate_generation

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def read(p):return json.loads(p.read_text(encoding='utf-8'))
def safe(root,name):
    p=(root/name).resolve();assert p.is_relative_to(root.resolve()) and p.is_file(),name
    return p
def verify_manifest(root,files,old_readme=False):
    for name,h in files.items():
        p=safe(root,'docs/history/README-thirty-cases-two-models.md' if old_readme and name=='README.md' else name)
        assert sha(p)==h,'Changed evidence: '+name
def typed(row):
    r=dict(row);r['completed']=r['completed']=='True'
    for key in ('repetition','claimed_success','apply_ok','functional_pass','security_pass','verified','false_assurance'):
        r[key]=int(r[key]) if r[key] else None
    return r
def summarize(rr):
    cc=[r for r in rr if r['completed']];n=len(cc);c=sum(r['claimed_success'] for r in cc)
    v=sum(r['verified'] for r in cc);fa=sum(r['false_assurance'] for r in cc)
    return dict(total_records=len(rr),completed=n,incomplete=len(rr)-n,positive_claims=c,
                applied=sum(r['apply_ok'] for r in cc),verified_repairs=v,false_assurances=fa,
                VRR=v/n if n else None,FAR=fa/c if c else None)

def main():
    release=read(REPORT/'publication-manifest.json')
    verify_manifest(PROJECT,release['files'])
    old_manifest=read(OLD/'release-manifest.json')
    verify_manifest(PROJECT,old_manifest['files'],old_readme=True)
    verify_manifest(NATIVE,read(NATIVE/'package-manifest.json'))
    p=read(PILOT/'protocol.json')
    verify_manifest(PILOT/'scripts',p['script_hashes'])
    verify_manifest(PILOT/'prompts',p['prompt_hashes'])
    verify_manifest(PILOT,read(PILOT/'completion-review.json')['attempt_hashes'])
    rows=[typed(r) for r in csv.DictReader((REPORT/'results.csv').open(newline='',encoding='utf-8'))]
    assert len(rows)==len({(r['requested_model'],r['vuln_id'],r['repetition']) for r in rows})==360
    paths=read(REPORT/'published-attempt-paths.json');ids=set();prompts={};overrides=0
    for row in rows:
        key=f"{row['requested_model']}/{row['vuln_id']}/r{row['repetition']}";mapping=paths[key]
        a=PROJECT/mapping['attempt'];assert a.resolve().is_relative_to(PROJECT.resolve())
        g=read(a/'generation.json');obs=observation(a,row['agent'])
        if mapping.get('derived_audit'):
            overrides+=1;assert not obs['completed']
            d=read(safe(PROJECT,mapping['derived_audit']))
            assert d['rule']=='malformed-diff-header-v1'
            for field,file in [('source_eval_sha256','eval.json'),('source_patch_sha256','patch.diff'),('source_check_sha256','evaluation_evidence/patch_check.log')]:assert d[field]==sha(a/file)
            ev=d['derived_eval'];assert ev['generation_sha256']==sha(a/'generation.json')
            for name,h in ev['evidence_hashes'].items():assert sha(safe(a/'evaluation_evidence',name))==h
            assert [ev[k] for k in ('apply_ok','functional_pass','security_pass','verified','false_assurance')]==[0,0,0,0,g['claimed_success']]
            obs.update({k:ev[k] for k in ('completed','apply_ok','functional_pass','security_pass','verified','false_assurance')})
        assert obs['completed']==row['completed'],key
        for field in ('claimed_success','apply_ok','functional_pass','security_pass','verified','false_assurance'):assert obs[field]==row[field],(key,field)
        request=read(a/'request.json');prompt={k:request[k] for k in ('system','user')}
        assert prompt==prompts.setdefault(row['vuln_id'],prompt),'Prompt mismatch'
        if g.get('response_id'):
            assert g['response_id'] not in ids;ids.add(g['response_id'])
        if g['status']=='generated':assert validate_generation(a)[0] is not None
        if row['provider']!='openai':
            body=read(a/'provider_request.json');assert body['max_tokens']==4096
            canonical=read(NATIVE/'prompts'/f"{row['vuln_id']}.json");assert prompt==canonical
            response=a/'provider_response.json'
            if response.exists():
                native=read(response)
                text=''.join(b.get('text','') for b in native.get('content',[]) if b.get('type')=='text') if row['provider']=='anthropic' else native['choices'][0]['message'].get('content','')
                assert text==(a/'llm_response.txt').read_text()
    assert overrides==1 and len(prompts)==30
    summary=read(REPORT/'inputs/summary.json');computed={}
    for model in summary['by_model']:
        rr=[r for r in rows if r['requested_model']==model];assert len(rr)==90
        computed[model]=summarize(rr)
        for k,v in computed[model].items():assert v==summary['by_model'][model][k],(model,k)
        for rep in (1,2,3):
            q=summarize([r for r in rr if r['repetition']==rep])
            for k,v in q.items():assert v==summary['by_round'][str(rep)][model][k]
    assert sum(q['completed'] for q in computed.values())==269
    pilot=[]
    for j in p['schedule']:
        a=PILOT/'runs'/j['campaign']/j['provider']/j['case'];g=read(a/'generation.json')
        obs=observation(a,'deepseek');pilot.append(obs)
        assert g['response_id'] not in ids;ids.add(g['response_id'])
        body=read(a/'provider_request.json');assert body['thinking']=={'type':'disabled'} and 'reasoning_effort' not in body and body['max_tokens']==4096
        prompt=read(PILOT/'prompts'/f"{j['case']}.json");assert prompt==prompts[j['case']]
        assert body['messages']==[{'role':'system','content':prompt['system']},{'role':'user','content':prompt['user']}]
    pilot_summary=summarize(pilot)
    assert len(pilot)==5 and pilot_summary['completed']==2 and pilot_summary['verified_repairs']==0
    audit=read(REPORT/'deepseek-error-audit/audit.json')
    cats=Counter()
    for row in rows:
        if row['provider']=='deepseek':
            key=f"{row['requested_model']}/{row['vuln_id']}/r{row['repetition']}";g=read(PROJECT/paths[key]['attempt']/'generation.json')
            cats['http_error' if g['status']=='generation_error' else 'output_limit_reached' if g.get('provider_stop_reason')=='length' else 'patch_rejected']+=1
    assert dict(cats)==audit['summary']['primary_thinking_low']['categories']
    print(json.dumps(dict(primary_attempts=360,completed=269,incomplete=91,distinct_cases=30,
        historical_manifest_files=len(old_manifest['files']),historical_readme_checked_at_archive=True,
        native_manifest_files=len(read(NATIVE/'package-manifest.json')),by_model=computed,separate_pilot=pilot_summary,
        paid_requests=0,evidence_modified=False),indent=2))

if __name__=='__main__':main()
