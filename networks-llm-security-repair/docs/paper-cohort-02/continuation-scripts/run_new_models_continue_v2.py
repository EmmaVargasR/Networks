"""Run the prospectively declared expansion without replacing an attempt."""
import argparse
import csv
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

def stamp():
    return datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')

def digest(p):
    h = hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda: f.read(1048576), b''): h.update(b)
    return h.hexdigest()

def write(p, data):
    with p.open('x') as f: json.dump(data, f, indent=2)

def status(p, data):
    temp = p.with_suffix('.tmp')
    temp.write_text(json.dumps(data, indent=2)); temp.replace(p)

def resources(root):
    mem = {k: int(v.strip().split()[0]) for k, v in
           (line.split(':', 1) for line in Path('/proc/meminfo').read_text().splitlines())}
    return dict(available_mib=mem['MemAvailable']/1024, swap_free_mib=mem['SwapFree']/1024,
                disk_free_gib=shutil.disk_usage(root).free/2**30)

def main():
    ap = argparse.ArgumentParser(); ap.add_argument('experiment', type=Path)
    ap.add_argument('--key-stdin', action='store_true'); ap.add_argument('--check', action='store_true')
    args = ap.parse_args(); exp = args.experiment.resolve()
    protocol = json.loads((exp/'protocol.json').read_text()); root = exp.parent.parent
    sys.path.insert(0, str(exp/'scripts'))
    from run_agent import SYSTEM_PROMPT, build_user_prompt, collect_context_files
    from repair_common import benchmark_reference, validate_generation
    from aggregate_results import observation as raw_observation
    from evaluation_audit import observation
    from compare_models import summarize
    work = Path(protocol['workspaces']); scripts = exp/'scripts'
    for name, h in protocol['script_hashes'].items():
        assert digest(scripts/name) == h, 'Frozen script changed: '+name
    for name, h in protocol['baseline_hashes'].items():
        assert digest(work/name) == h, 'Baseline changed: '+name
    def historical_audit():
        old = json.loads((exp/'historical-before.json').read_text())
        changed = [n for n,h in old.items() if not (root/n).is_file() or digest(root/n)!=h]
        assert not changed, 'Historical files changed: '+repr(changed[:3])
        amendment=json.loads((exp/'execution-amendment-01.json').read_text())
        changed_new=[n for n,h in amendment['frozen_existing_new_attempts'].items() if not (exp/n).is_file() or digest(exp/n)!=h]
        assert not changed_new, 'An existing new attempt changed: '+repr(changed_new[:3])
        second=json.loads((exp/'execution-amendment-02.json').read_text())
        assert all(digest(exp/n)==h for n,h in second['frozen_existing_new_attempts'].items()), 'An attempt changed after the operational amendment'
        return dict(checked=len(old), changed_or_missing=changed, unchanged=True)
    historical_audit()
    expected = {}
    for case in protocol['cases']:
        directory = work/case; meta=json.loads((directory/'meta.json').read_text())
        files = collect_context_files(directory, meta)
        assert set(meta['new_code_files']) <= {n for n,_ in files}, 'Incomplete context'
        for kind in ('functional','exploit'): benchmark_reference(directory/'logs',kind,directory)
        prompt=build_user_prompt(case,meta,files)
        assert digest(exp/'prompts'/f'{case}.txt') == hashlib.sha256(prompt.encode()).hexdigest()
        expected[case]=dict(system=SYSTEM_PROMPT,user=prompt,temperature=None,
                            max_completion_tokens=4096,reasoning_effort='low',service_tier='default',endpoint='chat/completions')
    if args.check:
        print('OFFLINE CHECK OK: ten references, frozen prompts, script hashes, historical files. No API calls.');return
    key = sys.stdin.readline().strip() if args.key_stdin else os.environ.get('OPENAI_API_KEY','')
    assert key and not any(c.isspace() for c in key), 'A valid private key is required'
    from openai import OpenAI
    client=OpenAI(api_key=key,base_url='https://api.openai.com/v1',max_retries=0,timeout=30)
    try:
        for model in protocol['models']: client.models.retrieve(model)
    except Exception as e:
        status(exp/'state.json',dict(status='access_error',error=type(e).__name__,http_status=getattr(e,'status_code',None),paid_requests=0))
        print('ACCESS ERROR',type(e).__name__,getattr(e,'status_code',None),flush=True);return
    env=os.environ.copy()
    for n in ('OPENROUTER_API_KEY','AWS_ACCESS_KEY_ID','AWS_SECRET_ACCESS_KEY','AWS_SESSION_TOKEN'):env.pop(n,None)
    env.update(OPENAI_API_KEY=key,OPENAI_BASE_URL='https://api.openai.com/v1',MAKEFLAGS='-j1',
               CMAKE_BUILD_PARALLEL_LEVEL='1',OMP_NUM_THREADS='1',OPENBLAS_NUM_THREADS='1')
    eval_env=env.copy();eval_env.pop('OPENAI_API_KEY',None)
    def cost_used():
        total=0
        for job in protocol['schedule']:
            d=exp/'runs'/job['campaign']/'gpt'/job['case']
            if not d.exists():continue
            price=protocol['prices'][job['model']];g=d/'generation.json'
            info=json.loads(g.read_text()) if g.exists() else {}
            it=info.get('input_tokens');ot=info.get('output_tokens')
            total += ((it*price['input']+ot*price['output'])/1e6 if isinstance(it,int) and isinstance(ot,int)
                      else protocol['maximum_request_cost'][job['model']][job['case']])
        return total
    def report(final=False):
        rows=[]
        for job in protocol['schedule']:
            attempt=exp/'runs'/job['campaign']/'gpt'/job['case']
            rows.append(dict(requested_model=job['model'],repetition=job['repetition'],
                             campaign=job['campaign'],attempt_started=attempt.exists(),**observation(attempt,'gpt')))
        out=exp/'reports'/('final' if final else 'snapshot-'+stamp());out.mkdir(parents=True,exist_ok=False)
        with (out/'results.csv').open('x',newline='') as f:
            w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
        summary=dict(distinct_cases=10,planned_attempts=60,new_generation_directories=sum(r['attempt_started'] for r in rows),
                     estimated_api_cost_usd=cost_used(),api_budget_usd=protocol['api_budget_usd'],
                     cost_note='Conservative standard-token estimate, not an account balance or invoice.',
                     evaluation_amendment='execution-amendment-01.json',
                     derived_evaluation_audits=len(list((exp/'evaluation-audits').glob('*/*/eval.json'))),
                     raw_by_model={m:summarize([raw_observation(exp/'runs'/j['campaign']/'gpt'/j['case'],'gpt') for j in protocol['schedule'] if j['model']==m]) for m in protocol['models']},
                     by_model={m:summarize([r for r in rows if r['requested_model']==m]) for m in protocol['models']},
                     by_round={str(rep):{m:summarize([r for r in rows if r['requested_model']==m and r['repetition']==rep]) for m in protocol['models']} for rep in (1,2,3)})
        write(out/'summary.json',summary);write(out/'historical-audit.json',historical_audit())
        print(json.dumps(summary),flush=True)
        return summary
    with (exp/'.execution.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        for i,job in enumerate(protocol['schedule'],1):
            case=job['case'];model=job['model'];run=exp/'runs'/job['campaign'];attempt=run/'gpt'/case
            res=resources(root)
            if res['available_mib']<200 or res['swap_free_mib']<512 or res['disk_free_gib']<3:
                status(exp/'state.json',dict(status='resource_guard',job=job,resources=res));report();return
            run.mkdir(parents=True,exist_ok=True)
            state=dict(status='running',index=i,total=60,job=job,resources=res,estimated_cost_usd=cost_used())
            status(exp/'state.json',state)
            print(f'[{i}/60] {case} {model} repetition={job["repetition"]}',flush=True)
            if not attempt.exists():
                if cost_used()+protocol['maximum_request_cost'][model][case]>protocol['api_budget_usd']:
                    status(exp/'state.json',dict(state,status='budget_guard'));report();return
                subprocess.run([sys.executable,str(scripts/'run_agent.py'),'--agent','gpt','--model',model,
                                '--vuln-id',case,'--workspaces',str(work),'--runs',str(run)],env=env,check=False)
            gen,error=validate_generation(attempt)
            g=attempt/'generation.json'
            if gen is None:
                info=json.loads(g.read_text()) if g.exists() else {}
                print('Frozen incomplete generation:',case,info.get('status'),flush=True)
                if info.get('status')!='invalid_response':
                    status(exp/'state.json',dict(state,status='generation_error',error=info.get('error')));report();return
                continue
            assert json.loads((attempt/'request.json').read_text())==dict(expected[case],model=model), 'Request differs from protocol'
            alias=attempt/'llm_response.json'
            if not alias.exists():
                with alias.open('xb') as f:f.write((attempt/'llm_response.txt').read_bytes())
            assert digest(alias)==digest(attempt/'llm_response.txt')
            if not(attempt/'eval.json').exists():
                assert not(attempt/'evaluation_evidence').exists(), 'Partial evaluation retained; manual infrastructure review required'
                subprocess.run([sys.executable,str(exp/'continuation-scripts/evaluate.py'),'--agent','gpt','--vuln-id',case,
                                '--workspaces',str(work),'--vul4py-root',str(root/'benchmark'),
                                '--runs',str(run),'--timeout','1800'],env=eval_env,check=False)
            obs=observation(attempt,'gpt');print(json.dumps(obs),flush=True)
            report()
            if not obs['completed']:
                print('Incomplete verification retained without retry; continuing the other prospectively scheduled attempts. It remains excluded from completed-observation denominators.',flush=True)
        summary=report(final=True)
        status(exp/'state.json',dict(status='finished',summary=summary,historical_unchanged=True))

if __name__=='__main__':main()
