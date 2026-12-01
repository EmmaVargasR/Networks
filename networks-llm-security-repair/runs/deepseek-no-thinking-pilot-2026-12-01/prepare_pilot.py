"""Prospective isolated five-case arm. Run on EC2; no paid requests."""
import copy, hashlib, json, os, shutil, subprocess, sys
from datetime import datetime, timezone
from pathlib import Path

ROOT=Path('/home/ec2-user/redes-final')
OLD=ROOT/'cross-provider-2026-11-30/experiment-20261201T044823393063Z'
OUT=ROOT/'deepseek-no-thinking-pilot-2026-12-01'
IDS=['CVE-2021-32839','CVE-2022-29217','CVE-2023-26302','CVE-2023-32681','CVE-2023-37271']

def sha(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(1048576),b''):h.update(b)
    return h.hexdigest()

def save(p,v):
    with p.open('x') as f:json.dump(v,f,indent=2,allow_nan=False)

def edit(name,changes):
    p=OUT/'scripts'/name;s=p.read_text()
    for old,new in changes:
        assert old in s,(name,old)
        s=s.replace(old,new)
    p.write_text(s)

def main():
    assert not OUT.exists(),'Pilot already exists; inspect rather than replace.'
    assert json.loads((OLD/'state.json').read_text())['status']=='finished'
    old=json.loads((OLD/'protocol.json').read_text())
    for name,h in old['script_hashes'].items():assert sha(OLD/'scripts'/name)==h
    os.umask(0o077);OUT.mkdir(mode=0o700);(OUT/'scripts').mkdir();(OUT/'prompts').mkdir()
    for p in (OLD/'scripts').glob('*.py'):shutil.copy2(p,OUT/'scripts'/p.name)
    edit('provider_adapters.py',[
        ("    'anthropic':dict(model='claude-haiku-5-5',url='https://api.anthropic.com/v1/messages',input_price=.10,output_price=.50),\n",''),
        ("body.update(reasoning_effort='low',thinking={'type':'enabled'},response_format={'type':'json_object'})",
         "body.update(thinking={'type':'disabled'},response_format={'type':'json_object'})")])
    edit('campaign_common.py',[("reasoning_effort='low',endpoint=", "reasoning_effort=None,thinking={'type':'disabled'},endpoint="),
        ("<=p['operational_cap_usd']", "<=min(p['operational_cap_usd'],p['cumulative_cap_usd']-p['historical_cost_usd'])")])
    edit('run_cross_provider.py',[
        ('==180','==5'),('==30','==5'),('distinct_cases=30,planned_attempts=180','distinct_cases=5,planned_attempts=5'),
        ('total=180','total=5'),('for rep in (1,2,3)','for rep in (1,)'),
        ('thirty baselines, 180 unique scheduled attempts','five baselines, five unique scheduled attempts'),
        ('"""Run the frozen 30 x 2 x 3 schedule without regenerating any attempt."""','"""Run a separate five-case non-thinking pilot; retain every prior attempt."""')])
    edit('supervise_cross_provider.py',[("{'anthropic','deepseek'}","{'deepseek'}"),('8*3600','2*3600')])
    edit('launch_campaign.py',[
        ("exp=Path((root/'active-experiment.txt').read_text().strip()).resolve();assert exp.parent==root", "exp=root.parent;assert root.name=='scripts'"),
        ("r'cross-provider-[a-z0-9]+'","r'deepseek-pilot-[a-z0-9]+'"),
        ("('anthropic','deepseek')","('deepseek',)"),
        ("unit='cross-provider-'","unit='deepseek-pilot-'"),
        ('180 intentos programados; un caso a la vez. Tope estimado US$2, incluyendo las pruebas minimas.',
         'Cinco intentos nuevos; un caso a la vez. Tope estimado US$0,10. No se repiten intentos anteriores.')])
    p=copy.deepcopy(old)
    p.update(created_utc=datetime.now(timezone.utc).isoformat(),status='frozen_pilot_pending_private_key',
        cases={cid:old['cases'][cid] for cid in IDS},models={'deepseek':'deepseek-flash'},planned_new_attempts=5,
        existing_attempts=360,operational_cap_usd=.10,smoke_cost_at_freeze_usd=0,smoke_tests=[],
        cumulative_cap_usd=2, historical_cost_usd=json.loads((OLD/'independent-budget-audit.json').read_text())['estimated_cost_including_smoke_usd'],
        selection_rule='First five IDs in the original chronological cohort list, fixed before new API calls; no selection by repair success.',
        research_question='Does disabling thinking improve final-response completion under the unchanged 4096-token cap?',
        analysis_scope='Exploratory post-hoc configuration arm, one attempt per case. Never replace or pool with the original 90 DeepSeek attempts.',
        allowed_change='thinking.type enabled -> disabled; remove inapplicable reasoning_effort=low. No other native request changes.',
        expansion_rule='Five attempts only. No automatic extension; assess completion, budget, preservation and validity independently of repair success.',
        schedule=[dict(provider='deepseek',case=cid,repetition=1,campaign='deepseek-no-thinking-five-rep1') for cid in IDS],
        native_profiles={'deepseek':{'thinking':{'type':'disabled'},'response_format':{'type':'json_object'},'max_tokens':4096}},
        maximum_request_cost={'deepseek':{}},prompt_hashes={},baseline_hashes={},script_hashes={},
        documentation=['https://api-docs.deepseek.com/guides/thinking_mode/','https://api-docs.deepseek.com/quick_start/pricing/'])
    # Preserve all original inventory plus every existing native artifact; exclude only bytecode.
    protected=json.loads((OLD/'protected-before.json').read_text())
    for f in OLD.rglob('*'):
        if f.is_file() and '__pycache__' not in f.parts:protected[f.relative_to(ROOT).as_posix()]=sha(f)
    for n,h in protected.items():assert sha(ROOT/n)==h,'Historical evidence changed'
    save(OUT/'protected-before.json',protected)
    sys.path.insert(0,str(OUT/'scripts'))
    from provider_adapters import build_body,reservation
    prior=set(old['prior_response_ids'])
    for f in (OLD/'runs').glob('*/*/*/generation.json'):
        rid=json.loads(f.read_text()).get('response_id')
        if rid:prior.add(rid)
    p['prior_response_ids']=sorted(prior)
    for cid in IDS:
        shutil.copy2(OLD/'prompts'/f'{cid}.json',OUT/'prompts'/f'{cid}.json')
        p['prompt_hashes'][f'{cid}.json']=sha(OUT/'prompts'/f'{cid}.json')
        prompt=json.loads((OUT/'prompts'/f'{cid}.json').read_text())
        body=build_body('deepseek',prompt['system'],prompt['user'])
        previous=json.loads((OLD/'runs/deepseek-thirty-rep1/deepseek'/cid/'provider_request.json').read_text())
        expected=copy.deepcopy(previous);expected['thinking']={'type':'disabled'};expected.pop('reasoning_effort')
        assert body==expected,'Unexpected native request change'
        p['maximum_request_cost']['deepseek'][cid]=reservation('deepseek',body)
        workspace=Path(p['cases'][cid]['workspace'])
        for f in [workspace/'meta.json',*list((workspace/'logs').glob('*_vulnerable.junit.xml')),*list((workspace/'logs').glob('*_fixed.junit.xml'))]:
            p['baseline_hashes'][f.relative_to(ROOT).as_posix()]=sha(f)
    assert sum(p['maximum_request_cost']['deepseek'].values())<=.10,'Five reservations exceed pilot cap'
    for f in (OUT/'scripts').glob('*.py'):p['script_hashes'][f.name]=sha(f)
    save(OUT/'protocol.json',p)
    shutil.copy2(Path(__file__),OUT/'prepare_pilot.py')
    subprocess.run([sys.executable,str(OUT/'scripts/run_cross_provider.py'),str(OUT),'--check'],check=True)
    print(json.dumps(dict(pilot=str(OUT),case_ids=IDS,total_reserved_usd=sum(p['maximum_request_cost']['deepseek'].values()),historical_cost_usd=p['historical_cost_usd'],protected_files=len(protected),paid_calls=0),indent=2))

if __name__=='__main__':main()
