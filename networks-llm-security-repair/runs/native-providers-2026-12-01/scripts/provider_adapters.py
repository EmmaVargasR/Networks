"""Official native request profiles and conservative usage accounting; no retries."""
import json
import httpx

PROFILES={
    'anthropic':dict(model='claude-haiku-5-5',url='https://api.anthropic.com/v1/messages',input_price=.10,output_price=.50),
    'deepseek':dict(model='deepseek-flash',url='https://api.deepseek.com/chat/completions',input_price=.30,output_price=1.20),
}

def build_body(provider,system,user,max_tokens=4096):
    assert type(max_tokens) is int and 1<=max_tokens<=4096
    p=PROFILES[provider]
    body=dict(model=p['model'],max_tokens=max_tokens,messages=[dict(role='user',content=user)],stream=False)
    if provider=='anthropic':
        body.update(system=system,thinking={'type':'adaptive'},output_config={'effort':'low'},service_tier='standard_only')
    else:
        body['messages'].insert(0,dict(role='system',content=system))
        body.update(reasoning_effort='low',thinking={'type':'enabled'},response_format={'type':'json_object'})
    return body

def reservation(provider,body):
    # Planning guard, not a tokenizer or provider-side billing limit.
    tokens=len(json.dumps(body,ensure_ascii=False).encode())+8192
    p=PROFILES[provider]
    multiplier=2 if provider=='anthropic' else 1
    return (tokens*p['input_price']*multiplier+body['max_tokens']*p['output_price'])/1e6

def usage_cost(provider,response):
    p=PROFILES[provider];u=response.get('usage') or {}
    if provider=='anthropic':
        fields=['input_tokens','output_tokens','cache_read_input_tokens','cache_creation_input_tokens']
        vals={k:u.get(k,0) for k in fields}
        if 'input_tokens' not in u or 'output_tokens' not in u:return None
        if any(type(v) is not int or v<0 for v in vals.values()):return None
        # Read tokens charged at uncached rate; cache writes reserved at 2x input.
        return ((vals['input_tokens']+vals['cache_read_input_tokens']+2*vals['cache_creation_input_tokens'])*p['input_price']+vals['output_tokens']*p['output_price'])/1e6
    it,ot=u.get('prompt_tokens'),u.get('completion_tokens')
    if type(it) is not int or type(ot) is not int or min(it,ot)<0:return None
    # Peak cache-miss rate regardless of actual time or cache discounts.
    return (it*p['input_price']+ot*p['output_price'])/1e6

def extract_text(provider,response):
    if provider=='anthropic':
        text=''.join(b.get('text','') for b in response.get('content',[]) if b.get('type')=='text')
        return text,response.get('stop_reason'),response.get('stop_reason')=='end_turn'
    choice=response['choices'][0]
    return choice['message'].get('content') or '',choice.get('finish_reason'),choice.get('finish_reason')=='stop'

class ProviderFailure(Exception):
    def __init__(self,kind,http_status=None):
        self.kind=kind;self.http_status=http_status
        super().__init__(kind)

def call_once(provider,body,key):
    headers={'Authorization':'Bearer '+key,'Content-Type':'application/json'}
    if provider=='anthropic':headers['anthropic-version']='2026-10-21'
    try:
        with httpx.Client(timeout=120,follow_redirects=False,trust_env=False) as client:
            response=client.post(PROFILES[provider]['url'],headers=headers,json=body)
            if response.status_code!=200:raise ProviderFailure('http_error',response.status_code)
            value=response.json()
            # Never serialize a returned secret, including an unexpected provider echo.
            if key in json.dumps(value):raise ProviderFailure('secret_echo_omitted')
            return value
    except httpx.HTTPError as exc:
        raise ProviderFailure(type(exc).__name__) from None
    except ValueError:
        raise ProviderFailure('invalid_provider_json') from None
    finally:headers.clear()
