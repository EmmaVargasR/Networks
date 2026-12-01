"""Verify published evidence and recompute primary/raw metrics without API calls."""
import csv
import hashlib
import json
from pathlib import Path
import sys

PROJECT=Path(__file__).resolve().parent.parent
REPORT=PROJECT/'reports/paper-thirty-cases-2026-11-30'
sys.path.insert(0,str(PROJECT/'scripts'))
from aggregate_results import observation

def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def summarize(rr):
    complete=[r for r in rr if r['completed']]
    n=len(complete);c=sum(r['claimed_success'] for r in complete)
    v=sum(r['verified'] for r in complete);fa=sum(r['false_assurance'] for r in complete)
    return dict(total_records=len(rr),completed=n,incomplete=len(rr)-n,positive_claims=c,
                verified_repairs=v,false_assurances=fa,VRR=v/n if n else None,FAR=fa/c if c else None)

def main():
    manifest=json.loads((REPORT/'release-manifest.json').read_text())
    for name,h in manifest['files'].items():
        p=PROJECT/name
        assert p.resolve().is_relative_to(PROJECT.resolve()) and p.is_file(),name
        assert digest(p)==h,'Changed published evidence: '+name
    rows=list(csv.DictReader((REPORT/'results.csv').open(newline='')))
    assert len(rows)==len({(r['requested_model'],r['vuln_id'],r['repetition']) for r in rows})==180
    primary=[];raw=[];requests={};response_ids=set();overrides=0
    for row in rows:
        folder=PROJECT/row['published_attempt_path']
        obs=observation(folder,'gpt');raw.append(dict(obs))
        assert obs.get('model')==row['model'],row['vuln_id']
        gen=json.loads((folder/'generation.json').read_text())
        assert gen['response_id'] not in response_ids;response_ids.add(gen['response_id'])
        request=json.loads((folder/'request.json').read_text());request.pop('model')
        encoded=json.dumps(request,sort_keys=True)
        if row['vuln_id'] in requests:assert requests[row['vuln_id']]==encoded
        requests[row['vuln_id']]=encoded
        if row['published_derived_audit_path']:
            assert not obs['completed'];overrides+=1
            audit=json.loads((PROJECT/row['published_derived_audit_path']).read_text())
            assert audit['rule']=='malformed-diff-header-v1'
            assert audit['source_eval_sha256']==digest(folder/'eval.json')
            assert audit['source_patch_sha256']==digest(folder/'patch.diff')
            assert audit['source_check_sha256']==digest(folder/'evaluation_evidence/patch_check.log')
            log=(folder/'evaluation_evidence/patch_check.log').read_text()
            assert 'patch fragment without header' in log and '[process exit 128]' in log
            ev=audit['derived_eval']
            assert ev['generation_sha256']==digest(folder/'generation.json')
            for name,h in ev['evidence_hashes'].items():assert digest(folder/'evaluation_evidence'/name)==h
            for key in ('claimed_success','confidence'):assert ev[key]==gen[key]
            assert [ev[k] for k in ('apply_ok','functional_pass','security_pass','verified','false_assurance')]==[0,0,0,0,gen['claimed_success']]
            obs.update({k:ev[k] for k in ('completed','apply_ok','functional_pass','security_pass','verified','false_assurance','notes')})
        assert str(obs['completed'])==row['completed']
        for key in ('claimed_success','confidence','apply_ok','functional_pass','security_pass','verified','false_assurance'):
            expected=float(row[key]) if row[key] else None
            assert obs[key]==expected,(row['vuln_id'],key)
        primary.append(obs)
    expected=json.loads((REPORT/'summary.json').read_text())
    result={}
    for model in ('gpt-6-luna','gpt-6.2-sol'):
        result[model]=summarize([r for r in primary if r['model']==model])
        raw_result=summarize([r for r in raw if r['model']==model])
        for k,v in result[model].items():assert expected['by_model'][model][k]==v,k
        for k,v in raw_result.items():assert expected['raw_by_model'][model][k]==v,k
    assert len(requests)==30 and overrides==1 and len(response_ids)==180
    print(json.dumps(dict(verified_files=len(manifest['files']),distinct_cases=30,unique_responses=180,
                         derived_classifications=overrides,by_model=result),indent=2))

if __name__=='__main__':main()
