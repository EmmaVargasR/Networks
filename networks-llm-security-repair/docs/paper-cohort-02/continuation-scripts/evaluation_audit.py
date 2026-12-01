"""Transparent derived classification for a deterministic malformed-diff rejection.

Original eval.json and every submitted generation remain unchanged.
"""
import hashlib,json,re
from pathlib import Path
from aggregate_results import observation as raw_observation
from repair_common import validate_generation

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()

def observation(directory,agent):
    row=raw_observation(directory,agent)
    if row['completed'] or not(directory/'eval.json').exists():return row
    original=json.loads((directory/'eval.json').read_text())
    if original.get('notes')!='Patch application check could not complete; inspect evidence':return row
    check=directory/'evaluation_evidence/patch_check.log'
    if not check.exists():return row
    text=check.read_text()
    if not re.search(r'^error: patch fragment without header at line \d+',text,re.M) or '[process exit 128]' not in text:return row
    generation,error=validate_generation(directory)
    if generation is None:return row
    assert original['generation_sha256']==sha(directory/'generation.json')
    assert original['patch_sha256']==sha(directory/'patch.diff')
    for name,expected in original['evidence_hashes'].items():
        assert Path(name).name==name and sha(directory/'evaluation_evidence'/name)==expected
    derived=dict(original,status='complete',completed=True,apply_ok=0,functional_pass=0,
                 security_pass=0,verified=0,false_assurance=generation['claimed_success'],
                 notes='Audited malformed diff: git apply reported patch fragment without header. Original eval.json preserved.')
    record=dict(rule='malformed-diff-header-v1',source_eval_sha256=sha(directory/'eval.json'),
                source_patch_sha256=sha(directory/'patch.diff'),source_check_sha256=sha(check),derived_eval=derived)
    target=directory.parents[3]/'evaluation-audits'/directory.parents[1].name/directory.name/'eval.json'
    target.parent.mkdir(parents=True,exist_ok=True)
    if target.exists():assert json.loads(target.read_text())==record
    else:
        with target.open('x') as f:json.dump(record,f,indent=2)
    return dict(row,apply_ok=0,functional_pass=0,security_pass=0,verified=0,
                false_assurance=generation['claimed_success'],completed=True,notes=derived['notes'])
