"""Frozen one-shot generation and estimated-budget accounting for native APIs."""
from datetime import datetime,timezone
import hashlib,json,math,time
from pathlib import Path
import re
from provider_adapters import PROFILES,ProviderFailure,build_body,call_once,extract_text,reservation,usage_cost
from repair_common import parse_payload

def stamp():return datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
def digest(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for b in iter(lambda:f.read(1048576),b''):h.update(b)
    return h.hexdigest()
def write(path,value):
    with Path(path).open('x',encoding='utf-8') as f:json.dump(value,f,indent=2,allow_nan=False)
def status(path,value):
    path=Path(path);temp=path.with_suffix('.tmp')
    temp.write_text(json.dumps(value,indent=2,allow_nan=False));temp.replace(path)
def used(exp):
    protocol=json.loads((exp/'protocol.json').read_text());total=protocol['smoke_cost_at_freeze_usd']
    for job in protocol['schedule']:
        a=exp/'runs'/job['campaign']/job['provider']/job['case']
        r=a/'call-reservation.json'
        if not r.exists():continue
        actual=a/'accounting.json'
        v=json.loads(actual.read_text())['charged_estimate_usd'] if actual.exists() else json.loads(r.read_text())['reserved_usd']
        assert type(v) in (int,float) and math.isfinite(v) and v>=0,'Invalid accounting'
        total+=v
    return total
def can_afford(exp,job):
    p=json.loads((exp/'protocol.json').read_text())
    return used(exp)+p['maximum_request_cost'][job['provider']][job['case']]<=min(p['operational_cap_usd'],p['cumulative_cap_usd']-p['historical_cost_usd'])

def generate(attempt,provider,case,prompt,key,expected_reservation):
    """Existing attempt means immutable output, including a failed request."""
    attempt=Path(attempt);attempt.mkdir(parents=True,exist_ok=False)
    body=build_body(provider,prompt['system'],prompt['user'],4096)
    assert reservation(provider,body)==expected_reservation
    request=dict(system=prompt['system'],user=prompt['user'],model=PROFILES[provider]['model'],provider=provider,
                 max_completion_tokens=4096,temperature=None,reasoning_effort=None,thinking={'type':'disabled'},endpoint=PROFILES[provider]['url'])
    write(attempt/'request.json',request);write(attempt/'provider_request.json',body)
    (attempt/'prompt.txt').write_bytes(prompt['user'].encode())
    write(attempt/'call-reservation.json',dict(reserved_usd=expected_reservation,provider=provider,created_utc=datetime.now(timezone.utc).isoformat()))
    info=dict(schema_version=2,agent=provider,vuln_id=case,provider=provider,requested_model=PROFILES[provider]['model'],
              model=PROFILES[provider]['model'],timestamp=datetime.now(timezone.utc).isoformat(),status='generation_error')
    cost=expected_reservation;known=False;started=time.monotonic()
    try:
        response=call_once(provider,body,key)
        write(attempt/'provider_response.json',response)
        actual=usage_cost(provider,response)
        if actual is not None:cost=actual;known=True
        text,stop,finished=extract_text(provider,response)
        (attempt/'llm_response.txt').write_bytes(text.encode())
        info.update(response_id=response.get('id'),model=response.get('model') or info['model'],raw_response=text,
                    provider_stop_reason=stop,stop_reason='stop' if finished else stop,provider_usage=response.get('usage'))
        u=response.get('usage') or {}
        if provider=='anthropic':
            it=sum(u.get(k,0) for k in ('input_tokens','cache_read_input_tokens','cache_creation_input_tokens')) if known else None
            ot=u.get('output_tokens')
        else:it,ot=u.get('prompt_tokens'),u.get('completion_tokens')
        info.update(input_tokens=it,output_tokens=ot,total_tokens=it+ot if type(it) is int and type(ot) is int else None)
        if info['model']!=info['requested_model']:raise ProviderFailure('returned_model_changed')
        try:
            if not finished:raise ValueError('Response did not finish normally')
            if not info.get('response_id'):raise ValueError('Missing response ID')
            payload=parse_payload(text)
        except (ValueError,TypeError,KeyError) as exc:
            info.update(status='invalid_response',parse_error=str(exc))
        else:
            (attempt/'patch.diff').write_bytes(payload['patch'].encode())
            (attempt/'llm_response.json').write_bytes(text.encode())
            info.update(status='generated',claimed_success=int(payload['claimed_success']),confidence=payload['confidence'],
                        context_files=re.findall(r'^--- FILE: (.+) ---$',prompt['user'],re.M),
                        hashes={n:digest(attempt/n) for n in ('request.json','llm_response.txt','patch.diff')})
    except ProviderFailure as exc:info.update(error=exc.kind,http_status=exc.http_status)
    except (ValueError,TypeError,KeyError,IndexError,AttributeError) as exc:info.update(error=type(exc).__name__)
    finally:
        info['latency_s']=round(time.monotonic()-started,4)
        write(attempt/'accounting.json',dict(charged_estimate_usd=cost,usage_known=known,reserved_usd=expected_reservation,
                                           note='Conservative estimate; unknown usage retains full reservation.'))
        write(attempt/'generation.json',info)
    return info
