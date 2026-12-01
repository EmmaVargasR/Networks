"""Create a separate four-model comparison; do not edit any frozen observation."""
import csv,json,sys
from collections import Counter
from pathlib import Path

def main():
    exp=Path(sys.argv[1]).resolve()
    sys.path.insert(0,str(exp/'scripts'))
    from aggregate_results import observation
    from compare_models import summarize
    from campaign_common import digest,used,write
    from run_cross_provider import offline_check
    state=json.loads((exp/'state.json').read_text());assert state['status']=='finished','Campaign is not finished'
    offline_check(exp)
    protocol=json.loads((exp/'protocol.json').read_text());root=Path(protocol['root'])
    historical=root/'paper-to30-20261201T004230801038Z/model-experiment-20261201T013846127831Z/analysis-thirty-cases'
    def typed(row):
        for k,v in list(row.items()):
            if v=='':row[k]=None
            elif k=='completed':assert v in ('True','False');row[k]=v=='True'
            elif k in ('repetition','claimed_success','apply_ok','functional_pass','security_pass','verified','false_assurance','input_tokens','output_tokens','total_tokens'):row[k]=int(v)
            elif k in ('confidence','latency_ms'):row[k]=float(v)
        return row
    with (historical/'results.csv').open(newline='') as f:rows=[typed(r) for r in csv.DictReader(f)]
    assert len(rows)==180
    cohorts={r['vuln_id']:r['cohort'] for r in rows}
    for r in rows:r['provider']='openai';r['comparison_phase']='historical_openai'
    generation_status=Counter();response_ids=[];errors=[];audit_count=0
    for j in protocol['schedule']:
        run=exp/'runs'/j['campaign'];a=run/j['provider']/j['case']
        gfile=a/'generation.json';g=json.loads(gfile.read_text()) if gfile.exists() else {}
        generation_status[(j['provider'],g.get('status','missing_record'))]+=1
        if g.get('response_id'):response_ids.append(g['response_id'])
        accounting=json.loads((a/'accounting.json').read_text()) if (a/'accounting.json').exists() else {}
        native=json.loads((a/'provider_request.json').read_text()) if (a/'provider_request.json').exists() else {}
        frozen=json.loads((exp/'prompts'/f'{j["case"]}.json').read_text())
        if native:
            if j['provider']=='anthropic':assert native['system']==frozen['system'] and native['messages'][0]['content']==frozen['user']
            else:assert native['messages'][0]['content']==frozen['system'] and native['messages'][1]['content']==frozen['user']
        if g.get('status')=='generated':
            from repair_common import validate_generation
            assert validate_generation(a)[0] is not None,'Generation integrity failure'
        obs=observation(a,j['provider'])
        if obs['completed']:audit_count+=1
        row=dict(cohort=cohorts[j['case']],requested_model=protocol['models'][j['provider']],provider=j['provider'],repetition=j['repetition'],
                 source_campaign=run.relative_to(root).as_posix(),comparison_phase='additional_native_providers',**obs)
        usage=g.get('provider_usage') or {}
        detail=usage.get('completion_tokens_details',{}) if j['provider']=='deepseek' else usage.get('output_tokens_details',{})
        row.update(generation_status=g.get('status'),provider_stop_reason=g.get('provider_stop_reason'),
                   generation_input_tokens=g.get('input_tokens'),generation_output_tokens=g.get('output_tokens'),
                   generation_latency_ms=round(g['latency_s']*1000,3) if type(g.get('latency_s')) in (int,float) else None,
                   reported_reasoning_tokens=detail.get('reasoning_tokens') if j['provider']=='deepseek' else detail.get('thinking_tokens'))
        rows.append(row)
        if not obs['completed']:errors.append(dict(case=j['case'],provider=j['provider'],repetition=j['repetition'],generation_status=g.get('status'),stop_reason=g.get('provider_stop_reason'),notes=obs.get('notes')))
    assert len(response_ids)==len(set(response_ids)) and not set(response_ids).intersection(protocol['prior_response_ids'])
    assert len(rows)==len({(r['requested_model'],r['vuln_id'],r['repetition']) for r in rows})==360
    assert len({r['vuln_id'] for r in rows})==30
    def outcome(r):
        if not r['completed']:return 'incomplete'
        if not r['apply_ok']:return 'patch_rejected'
        if r['verified']:return 'verified'
        if r['functional_pass']:return 'functional_pass_security_fail'
        if r['security_pass']:return 'functional_fail_security_pass'
        return 'functional_fail_security_fail'
    for r in rows:r['outcome']=outcome(r)
    models=['gpt-6-luna','gpt-6.2-sol','claude-haiku-5-5','deepseek-flash']
    old_summary=json.loads((historical/'summary.json').read_text())
    out=exp/'analysis-four-models';out.mkdir(exist_ok=False)
    fields=list(dict.fromkeys(k for r in rows for k in r))
    with (out/'results.csv').open('x',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(rows)
    summary=dict(distinct_cases=30,distinct_projects=24,planned_attempts=360,
        by_model={m:summarize([r for r in rows if r['requested_model']==m]) for m in models},
        raw_historical_openai_metrics=old_summary['raw_by_model'],
        by_round={str(rep):{m:summarize([r for r in rows if r['requested_model']==m and r['repetition']==rep]) for m in models} for rep in (1,2,3)},
        by_cohort={co:{m:summarize([r for r in rows if r['requested_model']==m and r['cohort']==co]) for m in models} for co in ('original_ten','additional_ten','third_ten')},
        outcomes={m:dict(Counter(r['outcome'] for r in rows if r['requested_model']==m)) for m in models},
        secondary_end_to_end_yield={m:dict(planned=90,complete=sum(r['completed'] for r in rows if r['requested_model']==m),
            verified=sum(r['verified'] for r in rows if r['requested_model']==m and r['completed']),
            verified_over_planned=sum(r['verified'] for r in rows if r['requested_model']==m and r['completed'])/90,
            note='Descriptive verified yield over all planned attempts; not the protocol VRR and not an assertion that unresolved tests failed.') for m in models},
        native_generation_status={provider:dict((s,n) for (p,s),n in generation_status.items() if p==provider) for provider in protocol['models']},
        incomplete_native=errors,new_comparison_cost_including_smoke_usd=used(exp),operational_cap_usd=protocol['operational_cap_usd'],
        notes=['Thirty vulnerabilities from 24 projects, not 360 independent vulnerability samples.',
               'Historical OpenAI results include one documented derived malformed-diff classification; two historical incomplete observations remain unchanged.',
               'Native providers were added after observing historical results. Prompt strings and cases match; API JSON enforcement, reasoning controls and tokenization differ.',
               'Generation errors, invalid/truncated responses and incomplete evaluation are retained explicitly and excluded from completed metric denominators.',
               'No best-of-three selection, no regeneration of failed research attempts and no manual patch repair.'])
    write(out/'summary.json',summary)
    write(out/'historical-audit.json',dict(unchanged=True,protected_files=len(json.loads((exp/'protected-before.json').read_text())),historical_csv_sha256=digest(historical/'results.csv')))
    with (out/'case-stability.csv').open('x',newline='') as f:
        fields=['cohort','model','vuln_id','completed','incomplete','positive_claims','verified_repairs','false_assurances','VRR','FAR']
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader()
        for m in models:
            for case in protocol['cases']:
                rr=[r for r in rows if r['requested_model']==m and r['vuln_id']==case];q=summarize(rr)
                w.writerow(dict(cohort=cohorts[case],model=m,vuln_id=case,**{k:q[k] for k in fields[3:]}))
    print(json.dumps(dict(cases=30,attempts=360,by_model=summary['by_model'],new_cost_including_smoke_usd=used(exp)),indent=2))
if __name__=='__main__':main()
