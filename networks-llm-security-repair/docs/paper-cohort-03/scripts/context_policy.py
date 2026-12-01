"""Select vulnerable source only; never read reference-fix file contents."""
from pathlib import Path
import subprocess
from run_agent import collect_context_files

def inspect_context(case,meta,fix_commit):
    files=collect_context_files(case,meta,max_files=8,max_bytes=60000)
    included={n for n,_ in files};missing=[];reference_only=[]
    for name in meta.get('new_code_files',[]):
        if name in included:continue
        if (case/'vulnerable'/name).is_file():missing.append(name);continue
        result=subprocess.run(['git','-C',str(case/'fixed'),'diff','--name-status',meta['vulnerable_ref'],fix_commit,'--',name],capture_output=True,text=True,timeout=30)
        if result.returncode==0 and result.stdout.strip().split('\t',1)==['A',name]:reference_only.append(name)
        else:missing.append(name)
    return files,dict(complete=bool(files) and not missing,files=sorted(included),omitted_files=missing,
                      reference_added_paths_not_sent_to_model=reference_only,
                      characters=sum(len(t) for _,t in files),max_files=8,max_characters=60000)
