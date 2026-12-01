"""Independently audit native usage and package new evidence and four-model analysis."""
import hashlib,json,re,sys,zipfile
from pathlib import Path

def main():
    exp=Path(sys.argv[1]).resolve();sys.path.insert(0,str(exp/'scripts'))
    from campaign_common import digest,used,write
    from provider_adapters import usage_cost
    from run_cross_provider import offline_check
    assert json.loads((exp/'state.json').read_text())['status']=='finished'
    assert (exp/'analysis-four-models/summary.json').is_file()
    offline_check(exp)
    protocol=json.loads((exp/'protocol.json').read_text());records=[];total=protocol['smoke_cost_at_freeze_usd']
    for j in protocol['schedule']:
        folder=exp/'runs'/j['campaign']/j['provider']/j['case']
        reserve=json.loads((folder/'call-reservation.json').read_text())['reserved_usd']
        account=json.loads((folder/'accounting.json').read_text()) if (folder/'accounting.json').exists() else {'charged_estimate_usd':reserve,'usage_known':False}
        response=folder/'provider_response.json'
        recalculated=usage_cost(j['provider'],json.loads(response.read_text())) if response.exists() else None
        expected=recalculated if recalculated is not None else reserve
        assert abs(account['charged_estimate_usd']-expected)<1e-12,'Accounting mismatch'
        total+=expected;records.append(dict(**j,estimated_usd=expected,usage_known=recalculated is not None))
    assert abs(total-used(exp))<1e-10 and total<=protocol['operational_cap_usd']
    write(exp/'independent-budget-audit.json',dict(estimated_cost_including_smoke_usd=total,smoke_cost_usd=protocol['smoke_cost_at_freeze_usd'],operational_cap_usd=protocol['operational_cap_usd'],attempts=records,note='Conservative standard/cache-miss/peak usage estimate, not invoice, balance or provider-enforced cap.'))
    files=[f for area in ('runs','scripts','prompts','analysis-four-models','reports/final') for f in (exp/area).rglob('*') if f.is_file() and '__pycache__' not in f.parts]
    files += [f for f in exp.glob('*.json') if f.is_file()]
    for p in files:
        assert not any(x in ('.env','.env.local','.venv','.git') for x in p.relative_to(exp).parts)
        assert not re.search(rb'\bsk-(?:proj-|svcacct-|ant-)?[A-Za-z0-9_-]{35,}',p.read_bytes()),'Potential API credential in '+str(p.relative_to(exp))
    manifest={p.relative_to(exp).as_posix():digest(p) for p in sorted(set(files))}
    target=exp/'four-models-native-evidence-and-analysis.zip'
    with zipfile.ZipFile(target,'x',zipfile.ZIP_DEFLATED) as z:
        for n in manifest:z.write(exp/n,n)
        z.writestr('package-manifest.json',json.dumps(manifest,indent=2))
    print(json.dumps(dict(zip=str(target),files=len(manifest),bytes=target.stat().st_size,cost_including_smoke_usd=total),indent=2))
if __name__=='__main__':main()
