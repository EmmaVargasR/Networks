"""Run the frozen 30 x 2 x 3 schedule without regenerating any attempt."""
import argparse,csv,fcntl,json,os,shutil,subprocess,sys
from pathlib import Path
from campaign_common import can_afford,digest,generate,stamp,status,used,write
from provider_adapters import PROFILES,build_body
from repair_common import benchmark_reference,validate_generation
from aggregate_results import observation
from compare_models import summarize

def resources(root):
    m={k:int(v.strip().split()[0]) for k,v in (x.split(':',1) for x in Path('/proc/meminfo').read_text().splitlines())}
    return dict(available_mib=m['MemAvailable']/1024,swap_free_mib=m['SwapFree']/1024,disk_free_gib=shutil.disk_usage(root).free/2**30)
def guard(exp):
    p=json.loads((exp/'protocol.json').read_text());r=resources(exp);g=p['resource_guards']
    return r,r['available_mib']<g['min_available_ram_mib'] or r['swap_free_mib']<g['min_swap_free_mib'] or r['disk_free_gib']<g['min_disk_free_gib']
def audit(exp):
    p=json.loads((exp/'protocol.json').read_text());root=Path(p['root']);before=json.loads((exp/'protected-before.json').read_text())
    bad=[n for n,h in before.items() if not(root/n).is_file() or digest(root/n)!=h]
    assert not bad,'Historical artifacts changed'
    return dict(protected_files_checked=len(before),unchanged=True,changed_or_missing=[])
def offline_check(exp):
    p=json.loads((exp/'protocol.json').read_text())
    for n,h in p['script_hashes'].items():assert digest(exp/'scripts'/n)==h,'Frozen script changed: '+n
    for n,h in p['prompt_hashes'].items():assert digest(exp/'prompts'/n)==h,'Frozen prompt changed'
    for n,h in p['baseline_hashes'].items():assert digest(Path(p['root'])/n)==h,'Baseline changed'
    for cid,case in p['cases'].items():
        for kind in ('functional','exploit'):benchmark_reference(Path(case['workspace'])/'logs',kind)
    assert len(p['schedule'])==len({(j['provider'],j['case'],j['repetition']) for j in p['schedule']})==180
    assert len(p['cases'])==30
    return audit(exp)
def report(exp,final=False):
    p=json.loads((exp/'protocol.json').read_text());rows=[]
    for j in p['schedule']:
        a=exp/'runs'/j['campaign']/j['provider']/j['case']
        row=dict(requested_model=PROFILES[j['provider']]['model'],provider=j['provider'],repetition=j['repetition'],campaign=j['campaign'],attempt_started=a.exists(),**observation(a,j['provider']))
        rows.append(row)
    out=exp/'reports'/('final' if final else 'snapshot-'+stamp());out.mkdir(parents=True)
    with (out/'results.csv').open('x',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    summary=dict(distinct_cases=30,planned_attempts=180,started=sum(r['attempt_started'] for r in rows),pending=sum(not r['attempt_started'] for r in rows),
                 incomplete_started=sum(r['attempt_started'] and not r['completed'] for r in rows),estimated_cost_including_smoke_usd=used(exp),operational_cap_usd=p['operational_cap_usd'],
                 cost_note='Estimated standard/peak pricing, not invoice, account balance or a provider-enforced billing limit.',
                 by_model={PROFILES[provider]['model']:summarize([r for r in rows if r['provider']==provider]) for provider in PROFILES},
                 by_round={str(rep):{PROFILES[provider]['model']:summarize([r for r in rows if r['provider']==provider and r['repetition']==rep]) for provider in PROFILES} for rep in (1,2,3)})
    write(out/'summary.json',summary);write(out/'historical-audit.json',audit(exp))
    return summary
def main():
    ap=argparse.ArgumentParser();ap.add_argument('experiment',type=Path);ap.add_argument('--check',action='store_true');ap.add_argument('--keys-stdin',action='store_true')
    args=ap.parse_args();exp=args.experiment.resolve();p=json.loads((exp/'protocol.json').read_text())
    offline_check(exp)
    if args.check:print('OFFLINE CHECK OK: thirty baselines, 180 unique scheduled attempts, frozen scripts/prompts and historical evidence. No API calls.');return
    assert args.keys_stdin,'Private stdin required'
    keys=json.loads(sys.stdin.readline());assert set(keys)==set(PROFILES)
    assert all(isinstance(k,str) and k and not any(c.isspace() for c in k) for k in keys.values())
    env={k:v for k,v in os.environ.items() if not k.endswith('_API_KEY') and not k.startswith('AWS_')}
    env.update(MAKEFLAGS='-j1',CMAKE_BUILD_PARALLEL_LEVEL='1',OMP_NUM_THREADS='1',OPENBLAS_NUM_THREADS='1')
    with (exp/'.execution.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        for index,j in enumerate(p['schedule'],1):
            r,blocked=guard(exp)
            if blocked:status(exp/'state.json',dict(status='resource_guard',index=index,job=j,resources=r));report(exp);return
            provider=j['provider'];cid=j['case'];a=exp/'runs'/j['campaign']/provider/cid
            state=dict(status='running',index=index,total=180,job=j,resources=r,estimated_cost_including_smoke_usd=used(exp))
            status(exp/'state.json',state);print(json.dumps(state),flush=True)
            if not a.exists():
                if not can_afford(exp,j):status(exp/'state.json',dict(state,status='budget_guard'));report(exp);return
                prompt=json.loads((exp/'prompts'/f'{cid}.json').read_text())
                g=generate(a,provider,cid,prompt,keys[provider],p['maximum_request_cost'][provider][cid])
                if g['status']=='generation_error':status(exp/'state.json',dict(state,status='provider_review_needed',error=g.get('error'),http_status=g.get('http_status')));report(exp);return
            accounting=a/'accounting.json'
            if accounting.exists():
                c=json.loads(accounting.read_text())
                if c['charged_estimate_usd']>c['reserved_usd'] or used(exp)>p['operational_cap_usd']:
                    status(exp/'state.json',dict(state,status='accounting_review_needed'));report(exp);return
            gen,error=validate_generation(a)
            if gen is None:
                print('Frozen incomplete generation retained; no retry:',cid,provider,flush=True);report(exp);continue
            response_ids=[]
            for old in (exp/'runs').glob('*/*/*/generation.json'):
                rid=json.loads(old.read_text()).get('response_id')
                if rid:response_ids.append(rid)
            if len(response_ids)!=len(set(response_ids)) or set(response_ids).intersection(p['prior_response_ids']):
                status(exp/'state.json',dict(state,status='response_identity_review_needed'));report(exp);return
            assert json.loads((a/'provider_request.json').read_text())==build_body(provider,gen_request_prompt(exp,cid)['system'],gen_request_prompt(exp,cid)['user'],4096)
            if not(a/'eval.json').exists():
                if (a/'evaluation_evidence').exists():status(exp/'state.json',dict(state,status='partial_evaluation_review_needed'));report(exp);return
                r,blocked=guard(exp)
                if blocked:status(exp/'state.json',dict(state,status='resource_guard',resources=r));report(exp);return
                workspace=Path(p['cases'][cid]['workspace'])
                result=subprocess.run([sys.executable,str(exp/'scripts/evaluate.py'),'--agent',provider,'--vuln-id',cid,'--workspaces',str(workspace.parent),
                                       '--vul4py-root',str(Path(p['root'])/'benchmark'),'--runs',str(exp/'runs'/j['campaign']),'--timeout','1800'],env=env,check=False)
                if not(a/'eval.json').exists():status(exp/'state.json',dict(state,status='evaluation_review_needed',worker_exit=result.returncode));report(exp);return
            obs=observation(a,provider);print(json.dumps({k:obs[k] for k in ('vuln_id','model','completed','apply_ok','functional_pass','security_pass','verified','false_assurance')}),flush=True)
            report(exp)
        summary=report(exp,True);status(exp/'state.json',dict(status='finished',summary=summary,historical_unchanged=True));print('Campaign finished',flush=True)
def gen_request_prompt(exp,cid):return json.loads((exp/'prompts'/f'{cid}.json').read_text())
if __name__=='__main__':main()
