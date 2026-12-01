"""Read-only forensic audit of 90 primary and five exploratory DeepSeek attempts.

No API calls, extraction-based repair, patch application or test execution.
Writes only a fresh sibling audit directory; verifies protected bytes before/after.
"""
import collections, hashlib, json, re, subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT=Path('/home/ec2-user/redes-final')
PRIMARY=ROOT/'cross-provider-2026-11-30/experiment-20261201T044823393063Z'
PILOT=ROOT/'deepseek-no-thinking-pilot-2026-12-01'

def sha(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(1048576),b''):h.update(b)
    return h.hexdigest()

def json_file(p):return json.loads(p.read_text())

def hunk_diagnostics(patch):
    """Count declared versus literal hunk lines; no whitespace or diff repair."""
    lines=patch.splitlines();out=[]
    pattern=r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@'
    i=0
    while i<len(lines):
        m=re.match(pattern,lines[i])
        if not m:i+=1;continue
        header=i;expected_old=int(m[2] or 1);expected_new=int(m[4] or 1)
        i+=1;old=new=0;invalid=[]
        while i<len(lines) and not lines[i].startswith(('@@ ','diff --git ','--- a/')):
            s=lines[i]
            if s.startswith(' '):old+=1;new+=1
            elif s.startswith('-'):old+=1
            elif s.startswith('+'):new+=1
            elif s.startswith('\\ No newline at end of file'):pass
            else:invalid.append(i+1)
            i+=1
        out.append(dict(header_line=header+1,declared_old=expected_old,actual_old=old,
                        declared_new=expected_new,actual_new=new,counts_match=(old==expected_old and new==expected_new),invalid_body_lines=invalid))
    return out

def inspect(a,arm,repetition):
    g=json_file(a/'generation.json');ev=json_file(a/'eval.json') if (a/'eval.json').exists() else {}
    request=json_file(a/'provider_request.json');response=json_file(a/'provider_response.json') if (a/'provider_response.json').exists() else None
    content=(a/'llm_response.txt').read_text() if (a/'llm_response.txt').exists() else None
    row=dict(arm=arm,repetition=repetition,case=a.name,source=a.relative_to(ROOT).as_posix(),
        generation_status=g['status'],http_status=g.get('http_status'),error=g.get('error'),parse_error=g.get('parse_error'),
        finish_reason=g.get('provider_stop_reason'),input_tokens=g.get('input_tokens'),output_tokens=g.get('output_tokens'),
        max_tokens=request['max_tokens'],thinking=request.get('thinking'),reasoning_effort=request.get('reasoning_effort'),
        json_mode=request.get('response_format'),evaluation_completed=ev.get('completed',False),
        apply_ok=ev.get('apply_ok'),verified=ev.get('verified'),false_assurance=ev.get('false_assurance'),
        tests_executed=False,reasoning_tokens=None,reasoning_characters=None,content_characters=len(content) if content is not None else None)
    if response:
        native=response['choices'][0]['message']
        assert native.get('content','')==content,'Saved text differs from provider content'
        row['provider_content_matches_saved_text']=True
        row['reasoning_characters']=len(native.get('reasoning_content') or '')
        row['reasoning_tokens']=(response.get('usage',{}).get('completion_tokens_details') or {}).get('reasoning_tokens')
    if g['status']=='generation_error':row['category']='http_error' if g.get('http_status') else 'generation_error'
    elif g.get('provider_stop_reason')=='length':row['category']='output_limit_reached'
    elif g['status']=='invalid_response':row['category']='invalid_response_contract'
    elif ev.get('completed') and ev.get('apply_ok')==0:row['category']='patch_rejected'
    elif ev.get('verified'):row['category']='verified_repair'
    elif ev.get('completed'):row['category']='test_failure'
    else:row['category']='incomplete_evaluation'
    if content is not None:
        try:
            candidate,end=json.JSONDecoder().raw_decode(content.lstrip())
            tail=content.lstrip()[end:]
            row['leading_json_object']=isinstance(candidate,dict)
            row['trailing_nonwhitespace']=bool(tail.strip())
            row['trailing_characters']=len(tail)
            row['trailing_html_break']=tail.startswith('</br>')
            row['trailing_additional_json_objects']=len(re.findall(r'\{\s*"claimed_success"\s*:',tail))
            row['trailing_special_marker_present']='<｜end▁of▁thinking｜>' in tail
            row['leading_keys']=sorted(candidate) if isinstance(candidate,dict) else None
            # Diagnostic metadata only. Never save/extract/re-evaluate the embedded patch.
            row['leading_json_is_not_an_accepted_generation']=g['status']!='generated'
        except (ValueError,TypeError):row['leading_json_object']=False
    patch=a/'patch.diff'
    if patch.exists():
        text=patch.read_text();row['patch_hunks']=hunk_diagnostics(text)
        row['patch_ends_with_newline']=text.endswith('\n')
        row['patch_files']=re.findall(r'^\+\+\+ (.+)$',text,re.M)
    log=a/'evaluation_evidence/patch_check.log'
    if log.exists():
        s=log.read_text();row['patch_check_errors']=[x for x in s.splitlines() if x.startswith('error:')]
        row['patch_rejection_type']='malformed_diff' if 'corrupt patch' in s or 'patch fragment without header' in s else 'context_mismatch' if 'patch does not apply' in s else 'other_application_failure'
    if arm=='exploratory_no_thinking' and a.name=='CVE-2021-32839' and patch.exists():
        source=ROOT/'pilot-workspaces'/a.name/'vulnerable'
        source_file=source/'sqlparse/filters/others.py'
        lines=source_file.read_text().splitlines()
        patch_lines=patch.read_text().splitlines()
        old_lines=[s[1:] for s in patch_lines[3:] if s.startswith((' ','-'))]
        starts=[i for i in range(len(lines)-len(old_lines)+1) if lines[i:i+len(old_lines)]==old_lines]
        row['old_hunk_matches_source_at_lines']=[i+1 for i in starts]
        row['hunk_has_no_trailing_context']=patch_lines[-1].startswith('+')
        row['source_continues_after_matching_hunk']=any(i+len(old_lines)<len(lines) for i in starts)
        checks=[]
        for extra in ([],['--unidiff-zero']):
            cmd=['git','apply','--check',*extra,str(patch)]
            result=subprocess.run(cmd,cwd=source,capture_output=True,text=True,check=False)
            checks.append(dict(command=cmd,returncode=result.returncode,stderr=result.stderr))
        row['read_only_diagnostic_checks']=checks
        row['source_file_sha256']=sha(source_file)
        row['source_file']=str(source_file)
        if starts and row['hunk_has_no_trailing_context'] and checks[0]['returncode']!=0 and checks[1]['returncode']==0:
            row['patch_rejection_type']='missing_trailing_context_under_frozen_git_policy'
            row['diagnostic_note']='Literal old hunk exists in source. Default git apply --check rejects it; diagnostic --check --unidiff-zero accepts its zero-trailing-context structure. Neither check applies the patch. Frozen evaluator and experimental rejection remain unchanged; no security claim is made.'
    evidence=a/'evaluation_evidence'
    row['tests_executed']=any(evidence.glob('*repair*.junit.xml'))
    if not row['tests_executed'] and row['category']=='patch_rejected':
        row['functional_security_zero_meaning']='Protocol gates set to zero after application failure; not observed failing test executions.'
    return row

def main():
    protected=json_file(PILOT/'protected-before.json')
    # Extend historical protection to the complete, already finished pilot.
    for f in PILOT.rglob('*'):
        if f.is_file() and '__pycache__' not in f.parts:protected[f.relative_to(ROOT).as_posix()]=sha(f)
    bad=[n for n,h in protected.items() if not (ROOT/n).is_file() or sha(ROOT/n)!=h]
    assert not bad,'Protected evidence changed before audit'
    rows=[]
    for root,arm in ((PRIMARY,'primary_thinking_low'),(PILOT,'exploratory_no_thinking')):
        p=json_file(root/'protocol.json')
        for j in p['schedule']:
            if j['provider']=='deepseek':rows.append(inspect(root/'runs'/j['campaign']/'deepseek'/j['case'],arm,j['repetition']))
    assert len(rows)==95
    summary={}
    for arm in ('primary_thinking_low','exploratory_no_thinking'):
        selected=[r for r in rows if r['arm']==arm]
        summary[arm]=dict(planned=len(selected),categories=dict(collections.Counter(r['category'] for r in selected)),
            stop_reasons=dict(collections.Counter(str(r['finish_reason']) for r in selected)),
            output_tokens_4096=sum(r['output_tokens']==4096 for r in selected),
            valid_generations=sum(r['generation_status']=='generated' for r in selected),
            completed_evaluations=sum(r['evaluation_completed'] for r in selected),
            test_executions=sum(r['tests_executed'] for r in selected),
            verified_repairs=sum(r['verified']==1 for r in selected),
            failures_with_reasoning_content=sum(bool(r['reasoning_characters']) and r['category']=='output_limit_reached' for r in selected))
    stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out=ROOT/('deepseek-error-audit-'+stamp);out.mkdir(mode=0o700)
    bad=[n for n,h in protected.items() if not (ROOT/n).is_file() or sha(ROOT/n)!=h]
    assert not bad,'Protected evidence changed during audit'
    audit=dict(created_utc=datetime.now(timezone.utc).isoformat(),summary=summary,rows=rows,
        protected_files_checked=len(protected),unchanged=True,api_calls=0,tests_rerun=0,patches_modified=0,
        protocol_note='Do not replace primary observations, salvage the first/last embedded JSON object, normalize malformed diffs or pool this post-hoc pilot as another primary repetition.')
    for name,value in [('audit.json',audit),('protected-hashes.json',protected)]:
        with (out/name).open('x') as f:json.dump(value,f,indent=2)
    report=['# DeepSeek error audit','',
        'Scope: 90 original thinking-low attempts and five separate exploratory non-thinking attempts. Read-only audit: no paid API calls, no reruns, no patch repair.','',
        '| Arm | Attempts | Output limit | HTTP errors | Invalid format | Rejected patches | Valid generations | Completed evaluation | Verified |',
        '|---|---:|---:|---:|---:|---:|---:|---:|---:|']
    for arm,s in summary.items():
        c=s['categories'];report.append(f"| {arm} | {s['planned']} | {c.get('output_limit_reached',0)} | {c.get('http_error',0)} | {c.get('invalid_response_contract',0)} | {c.get('patch_rejected',0)} | {s['valid_generations']} | {s['completed_evaluations']} | {s['verified_repairs']} |")
    report+=['','## Exploratory five-case findings','',
        '| Case | Finding |', '|---|---|']
    for r in rows:
        if r['arm']=='exploratory_no_thinking':
            finding='; '.join(r.get('patch_check_errors',[])) or f"Strict JSON rejected trailing content ({r.get('trailing_characters')} characters); original response retained."
            if r.get('diagnostic_note'):finding+=' Diagnostic: missing trailing context under the frozen default Git policy; literal old lines match source. Read-only relaxed check passes; original rejection retained.'
            report.append(f"| {r['case']} | {finding} |")
    report+=['','## Interpretation and limits','',
        'All five non-thinking responses ended with `stop`, while the same five cases in original repetition 1 ended with `length`. This small post-hoc observation is consistent with improved response completion under the unchanged output cap; it is not a controlled causal estimate of thinking alone.',
        '', 'Three normal stops still violated the output contract. Native JSON-object mode and a normal stop are not evidence that the returned content was a single valid JSON document; the stored provider envelope matches the saved text.',
        '', 'The two accepted pilot responses produced patches rejected before test execution. Functional/security indicators of zero in these records represent unmet verification gates, not executed failing tests. The rejected patches are final experimental outcomes and must not be corrected.',
        '', 'The sqlparse patch deserves a distinct application-policy caveat: its old hunk text exists verbatim at source line 23, but it has no trailing context although the file continues. Default git apply --check rejects it; a diagnostic-only --check --unidiff-zero accepts it. No patch was applied or re-evaluated. This shows a patch-format/application-policy failure, not evidence that the proposed code would fail security tests.',
        '', 'The one completed primary DeepSeek evaluation and the two completed pilot evaluations have no verified repairs. Conditional VRR/FAR have denominators 1 and 2, respectively; they cannot support a broad model ranking. Report incomplete attempts and completion rates alongside them.',
        '', 'Different collection times, a mutable model alias and a small compatibility-selected subset limit comparisons. Token counts are output-budget evidence, not proof that more tokens would yield a correct patch.',
        '', f"Preservation check: {len(protected)} protected files unchanged. API calls: 0. New test executions: 0. Modified patches: 0."]
    (out/'REPORT.md').write_text('\n'.join(report)+'\n')
    (out/'audit_deepseek_errors.py').write_bytes(Path(__file__).read_bytes())
    print(json.dumps(dict(directory=str(out),summary=summary,protected_files=len(protected)),indent=2))

if __name__=='__main__':main()
