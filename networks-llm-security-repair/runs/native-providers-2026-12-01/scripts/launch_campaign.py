"""Private terminal key entry and launch of the frozen, bounded background job."""
from datetime import datetime,timezone
import fcntl,getpass,hashlib,json,os,re,subprocess,sys,time
from pathlib import Path

def main():
    if not sys.stdin.isatty():raise SystemExit('Ejecuta en una terminal interactiva; no pases las claves como argumentos.')
    root=Path(__file__).resolve().parent
    exp=Path((root/'active-experiment.txt').read_text().strip()).resolve();assert exp.parent==root
    p=json.loads((exp/'protocol.json').read_text())
    assert hashlib.sha256(Path(__file__).read_bytes()).hexdigest()==p['script_hashes']['launch_campaign.py']
    state=exp/'state.json'
    if state.exists() and json.loads(state.read_text()).get('status')=='finished':raise SystemExit('La campana ya termino; no se repite.')
    with (exp/'.launch.lock').open('a') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise SystemExit('Ya se esta iniciando la campana.')
        marker=exp/'service-unit.txt'
        if marker.exists():
            unit=marker.read_text().strip();assert re.fullmatch(r'cross-provider-[a-z0-9]+',unit)
            check=subprocess.run(['systemctl','--user','is-active','--quiet',unit],capture_output=True)
            if check.returncode==0:raise SystemExit('La campana ya esta activa: '+unit+'. No se solicitan claves ni se duplica.')
        # The offline check runs before asking for credentials.
        subprocess.run([sys.executable,str(exp/'scripts/run_cross_provider.py'),str(exp),'--check'],check=True)
        keys={}
        for provider in ('anthropic','deepseek'):
            value=getpass.getpass('Pega la clave de '+provider+' (no se mostrara): ').strip()
            if not value or any(c.isspace() for c in value):raise SystemExit('Clave vacia o con espacios; no se inicia.')
            keys[provider]=value
        unit='cross-provider-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ').lower()
        env={k:v for k,v in os.environ.items() if not k.endswith('_API_KEY') and not k.startswith('AWS_')}
        with (exp/'service-launch.log').open('ab') as log:
            proc=subprocess.Popen(['systemd-run','--user','--quiet','--pipe','--unit='+unit,
                '--property=MemoryMax=550M','--property=MemorySwapMax=512M','--property=CPUQuota=80%',
                '--property=TasksMax=128','--property=Nice=10','--property=OOMPolicy=continue',
                sys.executable,'-u',str(exp/'scripts/supervise_cross_provider.py'),str(exp)],
                stdin=subprocess.PIPE,stdout=log,stderr=subprocess.STDOUT,env=env,start_new_session=True)
            proc.stdin.write((json.dumps(keys)+'\n').encode());proc.stdin.close();keys.clear();value=None
        marker.write_text(unit)
        time.sleep(3)
        if proc.poll() is not None and proc.returncode!=0:raise SystemExit('No se pudo iniciar el servicio; comparte este mensaje sin repetir la clave.')
        print('Campana enviada al servicio:',unit)
        s=exp/'supervisor-state.json'
        if s.exists():print('Estado del supervisor:',json.loads(s.read_text()).get('status'))
        print('Estado:',exp/'state.json')
        print('180 intentos programados; un caso a la vez. Tope estimado US$2, incluyendo las pruebas minimas.')
        print('Las claves quedan solo en memoria. No vuelvas a ejecutar el lanzador mientras el servicio este activo.')
if __name__=='__main__':main()
