"""Audit saved observations only. No model calls, patch execution or result edits."""
import csv
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

root=Path('/home/ec2-user/redes-final')
exp=root/'paper-to30-20261201T004230801038Z/model-experiment-20261201T013846127831Z'
rows=list(csv.DictReader((exp/'analysis-thirty-cases/results.csv').open(newline='')))
assert len(rows)==180
issues=[]; records=[]; requests=defaultdict(list); source_cache={}; response_ids=[]

def sha(data):return hashlib.sha256(data).hexdigest()
def problem(case,kind,detail):issues.append(dict(attempt=case,kind=kind,detail=detail))
def parse_xml(path,checkout):
    tree=ET.parse(path).getroot();cases={};duplicates=[];errors=[]
    for tc in tree.iter('testcase'):
        identity=tc.get('classname','')+'::'+tc.get('name','')
        identity=identity.replace(checkout.rstrip('/')+'/', '<CHECKOUT>/')
        if identity in cases:duplicates.append(identity)
        tag=next((t for t in ('error','failure','skipped') if tc.find(t) is not None),'pass')
        cases[identity]=tag
        if tag=='error':
            er=tc.find('error');text=(er.get('message','')+'\n'+(er.text or ''))
            errors.append(dict(test=identity,syntax_error='SyntaxError:' in text,
                               tail=text[-2500:]))
    return dict(cases=cases,counts=dict(Counter(cases.values())),duplicates=duplicates,errors=errors)

for row in rows:
    key=f"{row['requested_model']}/{row['vuln_id']}/r{row['repetition']}"
    folder=root/row['source_campaign']/'gpt'/row['vuln_id']
    g=json.loads((folder/'generation.json').read_text());ev=json.loads((folder/'eval.json').read_text())
    req=json.loads((folder/'request.json').read_text());raw=(folder/'llm_response.txt').read_bytes()
    payload=json.loads(raw);patch=(folder/'patch.diff').read_bytes()
    for n,h in g.get('hashes',{}).items():
        if sha((folder/n).read_bytes())!=h:problem(key,'generation_hash',n)
    if patch!=payload['patch'].encode():problem(key,'patch_response_mismatch','patch.diff')
    if int(payload['claimed_success'])!=g['claimed_success'] or payload['confidence']!=g['confidence']:
        problem(key,'claim_response_mismatch','claim/confidence')
    if ev.get('generation_sha256')!=sha((folder/'generation.json').read_bytes()):problem(key,'evaluation_link','generation')
    if ev.get('patch_sha256')!=sha(patch):problem(key,'evaluation_link','patch')
    evidence=folder/'evaluation_evidence'
    for n,h in ev.get('evidence_hashes',{}).items():
        if not (evidence/n).is_file() or sha((evidence/n).read_bytes())!=h:problem(key,'evidence_hash',n)
    response_ids.append(g.get('response_id'))
    normalized={k:v for k,v in req.items() if k!='model'}
    requests[row['vuln_id']].append(dict(key=key,hash=sha(json.dumps(normalized,sort_keys=True).encode()),
                                     system_hash=sha(req['system'].encode()),settings={k:v for k,v in req.items() if k not in ('system','user','model')}))
    roots=json.loads((evidence/'source_roots.json').read_text())
    meta=json.loads((evidence/'case_meta.json').read_text())
    blocks=re.findall(r'--- FILE: ([^\n]+) ---\n(.*?)\n--- END FILE: \1 ---',req['user'],re.S)
    block_paths=[n for n,_ in blocks]
    if not blocks:problem(key,'no_source_blocks','Cannot independently parse source blocks')
    declared=meta.get('new_code_files',[])
    source_findings=[]
    for name,text in blocks:
        ck=(roots['vulnerable'],meta['vulnerable_ref'],name)
        if ck not in source_cache:
            res=subprocess.run(['git','-C',roots['vulnerable'],'show',meta['vulnerable_ref']+':'+name],capture_output=True)
            # Path.read_text uses universal newlines in the frozen generator.
            source_cache[ck]=res.stdout.decode('utf-8',errors='replace').replace('\r\n','\n').replace('\r','\n').rstrip() if res.returncode==0 else None
        if source_cache[ck]!=text:source_findings.append(name)
        if any(p.lower() in ('test','tests') for p in Path(name).parts):problem(key,'test_file_in_prompt',name)
    if source_findings:problem(key,'source_commit_mismatch',source_findings)
    if meta.get('fix_commit') and meta['fix_commit'] in req['user']:problem(key,'reference_hash_in_prompt','fix_commit')
    checks={};baseline_status={};witnesses={}
    for kind in ('functional','exploit'):
        b={side:parse_xml(evidence/f'{kind}_{side}.junit.xml',roots[side]) for side in ('vulnerable','fixed')}
        required={k for k,v in b['vulnerable' if kind=='functional' else 'fixed']['cases'].items() if v!='skipped'}
        valid=bool(required) and not any(v['errors'] or v['duplicates'] for v in b.values())
        valid=valid and not any(t=='failure' for t in b['fixed']['cases'].values())
        if kind=='functional':valid=valid and not any(t=='failure' for t in b['vulnerable']['cases'].values())
        else:
            failed={k for k,v in b['vulnerable']['cases'].items() if v=='failure'}
            valid=valid and bool(failed) and all(b['fixed']['cases'].get(k)=='pass' for k in failed)
        baseline_status[kind]=dict(valid=valid,vulnerable=b['vulnerable']['counts'],fixed=b['fixed']['counts'])
        if not valid:problem(key,'invalid_reference',kind)
        xmls=list(evidence.glob(f'{kind}_repair*.junit.xml'))
        if xmls:
            c=parse_xml(xmls[0],roots['candidate'])
            missing=sorted(required-set(k for k,v in c['cases'].items() if v!='skipped'))
            checks[kind]=dict(counts=c['counts'],missing_required=len(missing),duplicates=c['duplicates'],
                              errors=c['errors'][:2],saved_status=ev.get('checks',{}).get(kind,{}).get('status'))
            if kind=='exploit':
                witnesses={k:c['cases'].get(k,'missing') for k,v in b['vulnerable']['cases'].items() if v=='failure'}
            if ev.get('checks',{}).get(kind,{}).get('status')=='pass' and (missing or c['duplicates'] or c['errors'] or 'failure' in c['counts']):
                problem(key,'unsupported_pass',kind)
    if ev.get('completed'):
        a,f,s,c=[ev[n] for n in ('apply_ok','functional_pass','security_pass','claimed_success')]
        if ev['verified']!=a*f*s or ev['false_assurance']!=c*(1-a*f*s):problem(key,'indicator_formula','eval.json')
    targets=sorted(set(re.findall(r'^\+\+\+ b/(.+)$',patch.decode(errors='replace'),re.M)))
    test_targets=[n for n in targets if any(p.lower() in ('tests','test') for p in Path(n).parts)]
    if test_targets:problem(key,'patch_modifies_tests',test_targets)
    log=(evidence/'patch_check.log').read_text(errors='replace') if (evidence/'patch_check.log').exists() else ''
    rejection=('malformed_diff' if re.search(r'corrupt patch|fragment without header|No valid patches|no valid patches|unrecognized input',log) else
               'context_or_path_mismatch' if re.search(r'does not apply|patch failed|No such file|already exists',log) else
               'empty_patch' if not patch.strip() else 'other')
    records.append(dict(attempt=key,cohort=row['cohort'],model=row['requested_model'],vuln_id=row['vuln_id'],repetition=int(row['repetition']),
                        completed_primary=row['completed']=='True',completed_raw=bool(ev.get('completed')),
                        outcome_primary=row['outcome'],patch_rejection_reason=rejection if row['apply_ok']=='0' else None,
                        source_files=block_paths,source_matches_vulnerable_commit=not source_findings,patch_targets=targets,
                        functional_security_overlap=len(set(json.loads((evidence/'baseline.json').read_text())['functional']['cases']) & set(json.loads((evidence/'baseline.json').read_text())['exploit']['cases'])),
                        baseline=baseline_status,checks=checks,notes=ev.get('notes','')))
    records[-1]['original_security_witness_outcomes']=witnesses
    records[-1]['stop_reason']=g.get('stop_reason')
    records[-1]['model_matches_request']=g.get('requested_model',g.get('model'))==req['model']

pairing={case:dict(observations=len(rr),unique_requests_excluding_model=len({r['hash'] for r in rr}),
                  settings=rr[0]['settings']) for case,rr in requests.items()}
for case,rr in pairing.items():
    if rr['observations']!=6 or rr['unique_requests_excluding_model']!=1:problem(case,'request_comparability',rr)
if None in response_ids or len(set(response_ids))!=180:problem('all','response_id_uniqueness',dict(unique=len(set(response_ids))))
protected=json.loads((exp/'historical-before.json').read_text())
changed=[n for n,h in protected.items() if not(root/n).is_file() or sha((root/n).read_bytes())!=h]
if changed:problem('all','historical_integrity',changed)
summary=dict(created_utc=datetime.now(timezone.utc).isoformat(),attempts=180,cases=30,
             unique_response_ids=len(set(response_ids)),paired_request_comparability=pairing,
             historical_files_checked=len(protected),historical_changed=changed,
             issues=issues,outcomes_by_model={m:dict(Counter(r['outcome_primary'] for r in records if r['model']==m)) for m in sorted({r['model'] for r in records})},
             rejection_reasons_by_model={m:dict(Counter(r['patch_rejection_reason'] for r in records if r['model']==m and r['patch_rejection_reason'])) for m in sorted({r['model'] for r in records})},
             incomplete_records=[r for r in records if not r['completed_primary']],
             security_suite_overlap_cases=len({r['vuln_id'] for r in records if r['functional_security_overlap']}),
             witness_pass_but_security_suite_fail=[r['attempt'] for r in records if r['original_security_witness_outcomes'] and all(v=='pass' for v in r['original_security_witness_outcomes'].values()) and r['checks'].get('exploit',{}).get('saved_status')=='fail'],
             stop_reasons=dict(Counter(r['stop_reason'] for r in records)),
             note='No patches or tests executed. Original observations unchanged. Source-only checks do not rule out training-data contamination. File selection uses reference-change localization.')
out=exp.parent/('audit-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ'));out.mkdir()
(out/'audit-summary.json').write_text(json.dumps(summary,indent=2))
(out/'attempt-audit.json').write_text(json.dumps(records,indent=2))
with (out/'attempt-audit.csv').open('x',newline='') as f:
    fields=['attempt','cohort','model','vuln_id','repetition','completed_primary','completed_raw','outcome_primary','patch_rejection_reason','source_matches_vulnerable_commit','functional_security_overlap','notes']
    w=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');w.writeheader();w.writerows(records)
(out/'auditor.py').write_bytes(Path(__file__).read_bytes())
print(json.dumps(dict(output=str(out),attempts=180,issues=issues,outcomes=summary['outcomes_by_model'],rejection_reasons=summary['rejection_reasons_by_model'],historical_unchanged=not changed),indent=2))
