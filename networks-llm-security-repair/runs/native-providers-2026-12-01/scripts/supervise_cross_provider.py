"""Keep keys in memory; wait for resources; never automatically retry API errors."""
from datetime import datetime,timezone
import fcntl,json,os,subprocess,sys,time
from pathlib import Path
from campaign_common import digest,status
from run_cross_provider import resources

def main():
    exp=Path(sys.argv[1]).resolve();p=json.loads((exp/'protocol.json').read_text())
    for n,h in p['script_hashes'].items():assert digest(exp/'scripts'/n)==h
    with (exp/'.supervisor.lock').open('a') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise SystemExit('Supervisor already active; no new calls.')
        keys=json.loads(sys.stdin.readline());assert set(keys)=={'anthropic','deepseek'}
        env={k:v for k,v in os.environ.items() if not k.endswith('_API_KEY') and not k.startswith('AWS_')}
        deadline=time.monotonic()+8*3600
        def save(d):
            d['updated_utc']=datetime.now(timezone.utc).isoformat();status(exp/'supervisor-state.json',d)
        while time.monotonic()<deadline:
            r=resources(exp);g=p['resource_guards']
            if r['disk_free_gib']<g['min_disk_free_gib'] or r['swap_free_mib']<g['min_swap_free_mib']:
                save(dict(status='resource_review_needed',resources=r));break
            if r['available_mib']<g['min_available_ram_mib']:
                save(dict(status='waiting_for_memory',resources=r));time.sleep(20);continue
            save(dict(status='running_frozen_worker',resources=r))
            proc=subprocess.run([sys.executable,'-u',str(exp/'scripts/run_cross_provider.py'),str(exp),'--keys-stdin'],
                                input=json.dumps(keys)+'\n',text=True,env=env,check=False)
            state=json.loads((exp/'state.json').read_text()) if (exp/'state.json').exists() else {}
            if proc.returncode==0 and state.get('status')=='resource_guard':
                save(dict(status='waiting_after_resource_guard',worker_state=state));time.sleep(20);continue
            if state.get('status') in ('finished','budget_guard'):
                save(dict(status=state['status'],worker_exit=proc.returncode));break
            marker=exp/'.resume-reviewed';old=marker.read_bytes() if marker.exists() else None
            save(dict(status='waiting_for_review',worker_exit=proc.returncode,worker_state=state))
            while time.monotonic()<deadline:
                if marker.exists() and marker.read_bytes()!=old:break
                time.sleep(20)
            else:save(dict(status='review_deadline_reached'));break
        else:save(dict(status='waiting_deadline_reached'))
        keys.clear()
if __name__=='__main__':main()
