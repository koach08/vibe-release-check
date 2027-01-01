"""Opt-in defensive artifact and agent-config checks; standard library, no execution/network."""
import hashlib,json,os,re,stat
from pathlib import Path,PurePosixPath
from urllib.parse import quote

MAX_CONFIG=1_048_576
MAX_ENTRIES=10_000
MAX_ARTIFACT_FILE=32*1024*1024
MAX_ARTIFACT_TOTAL=256*1024*1024
CONFIGS=('.mcp.json','mcp.json','.claude/settings.json','.claude/settings.local.json','.cursor/mcp.json','.vscode/mcp.json','.codex/config.toml')
KEY_SHAPE=re.compile(r'(?i)(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,}|AKIA[A-Z0-9]{16}|eyJ[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\.[a-z0-9_-]{8,})')

def safe_relative(value):
    if not isinstance(value,str) or not value or '\\' in value or '\x00' in value or ':' in value:raise ValueError('invalid relative path')
    parts=value.split('/')
    if any(x in ('','.','..') for x in parts):raise ValueError('invalid relative path')
    if PurePosixPath(value).is_absolute():raise ValueError('invalid relative path')
    return parts

def local_path(root,value):
    p=root
    for part in safe_relative(value):
        p=p/part
        s=p.lstat()
        if stat.S_ISLNK(s.st_mode):raise ValueError('link refused')
    return p

def bounded_read(p,limit):
    before=p.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_size>limit:raise ValueError('not a bounded regular file')
    fd=os.open(p,os.O_RDONLY|os.O_NONBLOCK|getattr(os,'O_NOFOLLOW',0))
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        if (st.st_dev,st.st_ino)!=(before.st_dev,before.st_ino) or st.st_nlink!=1 or not stat.S_ISREG(st.st_mode) or st.st_size>limit:raise ValueError('changed file')
        raw=f.read(limit+1)
        end=os.fstat(f.fileno())
        if len(raw)!=st.st_size or (st.st_size,st.st_mtime_ns)!=(end.st_size,end.st_mtime_ns):raise ValueError('changed file')
        return raw

def show_path(value):
    return KEY_SHAPE.sub('[REDACTED]',''.join(c if c.isprintable() else '?' for c in value))

def finding(rule,severity,file,advice):
    return dict(rule=rule,severity=severity,file=show_path(file),line=1,advice=advice)

def coverage(status='not_requested'):
    return dict(status=status,files_checked=0,skipped=0,limit_reached=False,findings=[])

def strict_json(text):
    def unique(pairs):
        out={}
        for k,v in pairs:
            if k in out:raise ValueError('duplicate key')
            out[k]=v
        return out
    return json.loads(text,object_pairs_hook=unique)

def load_manifest(root,name):
    data=strict_json(bounded_read(local_path(root,name),MAX_CONFIG).decode('utf-8'))
    if not isinstance(data,dict) or set(data)!={'schema','files'} or type(data.get('schema')) is not int or data.get('schema')!=1 or not isinstance(data.get('files'),list) or len(data['files'])>MAX_ENTRIES:raise ValueError('unsupported manifest')
    out={}
    for row in data['files']:
        if not isinstance(row,dict) or set(row)!={'path','sha256'}:raise ValueError('invalid manifest entry')
        n=row['path'];safe_relative(n)
        h=row['sha256']
        if n in out or not isinstance(h,str) or re.fullmatch('[a-fA-F0-9]{64}',h) is None:raise ValueError('invalid manifest entry')
        out[n]=h.lower()
    return out

def artifact_check(root,artifact,manifest=None):
    r=coverage('complete');r['drift']='not_requested'
    try:
        base=local_path(root,artifact)
        if not base.is_dir():raise ValueError('expected artifact directory')
    except (OSError,ValueError):
        r['status']='incomplete';r['skipped']=1;return r
    expected=None
    if manifest:
        try:
            mpath=local_path(root,manifest)
            if mpath==base or base in mpath.parents:raise ValueError('manifest must be outside artifact')
            expected=load_manifest(root,manifest);r['drift']='compared'
        except (OSError,ValueError,UnicodeError,RecursionError):
            r['status']='incomplete';r['skipped']+=1;r['drift']='invalid_manifest'
    seen=set();count=total=0;stop=False
    def err(_):r['skipped']+=1
    for d,dirs,files in os.walk(base,followlinks=False,onerror=err):
        dirs.sort();files.sort()
        for n in list(dirs):
            q=Path(d)/n;count+=1
            if count>MAX_ENTRIES:stop=True;break
            rel=q.relative_to(root).as_posix()
            try:
                if n=='.git':r['findings'].append(finding('artifact-git-metadata','high',rel,'Git metadata inside explicitly selected distributable tree; exclude before publishing.'))
                if q.is_symlink():r['skipped']+=1;dirs.remove(n)
            except OSError:r['skipped']+=1;dirs.remove(n)
        if stop:break
        for n in files:
            count+=1
            if count>MAX_ENTRIES:stop=True;break
            p=Path(d)/n;a=p.relative_to(base).as_posix();rel=p.relative_to(root).as_posix();seen.add(a)
            try:
                s=p.lstat()
                if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1:r['skipped']+=1;continue
                r['files_checked']+=1
            except OSError:r['skipped']+=1;continue
            low=n.lower()
            if low=='.git' or low in ('id_rsa','id_ed25519') or low.endswith(('.pem','.p12','.pfx','.key')) or (low.startswith('.env') and low not in ('.env.example','.env.sample','.env.template')):
                r['findings'].append(finding('artifact-sensitive-file','high',rel,'Sensitive-looking filename in the selected distributable tree; verify intent and exclusion. No file content shown.'))
            if low.endswith('.map'):
                r['findings'].append(finding('artifact-source-map','review',rel,'Source map presence in selected client artifact; verify intended distribution, source content and access.'))
            if low in ('.ds_store','debug.log','npm-debug.log') or low.endswith('.sql'):
                r['findings'].append(finding('artifact-review-file','review',rel,'Development metadata or database script in distributable scope; review contents separately.'))
            if expected is not None:
                if a not in expected:
                    r['findings'].append(finding('artifact-drift-extra','high',rel,'File is absent from the supplied expected manifest.'))
                    continue
                if s.st_size>MAX_ARTIFACT_FILE or total+s.st_size>MAX_ARTIFACT_TOTAL:r['skipped']+=1;continue
                try:
                    raw=bounded_read(p,min(MAX_ARTIFACT_FILE,MAX_ARTIFACT_TOTAL-total));total+=len(raw)
                    if hashlib.sha256(raw).hexdigest()!=expected[a]:
                        r['findings'].append(finding('artifact-drift-changed','high',rel,'Digest differs from the supplied expected artifact manifest; verify build provenance.'))
                except (OSError,ValueError):r['skipped']+=1
        if stop:break
    if not r['files_checked']:r['skipped']+=1
    if expected is not None:
        # Do not claim missing artifacts on an incomplete traversal.
        if stop or r['skipped']:r['drift']='incomplete'
        else:
            for a in sorted(set(expected)-seen):
                r['findings'].append(finding('artifact-drift-missing','high',artifact+'/'+a,'Expected manifest entry is absent from the selected artifact tree.'))
    r['limit_reached']=stop
    if r['skipped'] or stop:r['status']='incomplete'
    return r

def agent_check(root):
    r=coverage('complete');found=0
    for name in CONFIGS:
        p=root/name
        # Missing optional files are normal; a symlink/dangling path must not be read.
        if not os.path.lexists(p):continue
        found+=1
        try:
            path=local_path(root,name)
            text=bounded_read(path,MAX_CONFIG).decode('utf-8')
            if name.endswith('.toml'):
                import tomllib
                data=tomllib.loads(text)
            else:data=strict_json(text)
            if not isinstance(data,dict):raise ValueError('unsupported config')
        except (OSError,ValueError,UnicodeError,ImportError,RecursionError):
            r['skipped']+=1;continue
        r['files_checked']+=1
        hits=set();todo=[data];nodes=0
        while todo:
            x=todo.pop();nodes+=1
            if nodes>MAX_ENTRIES:r['limit_reached']=True;break
            if isinstance(x,dict):
                for k,v in x.items():
                    key=str(k).replace('_','').replace('-','').lower()
                    if key in ('dangerouslyskippermissions','enableallprojectmcpservers','bypasspermissions','trust') and v is True:hits.add('agent-wide-trust')
                    if key in ('autoapprove','alwaysallow','allowedtools') and (v is True or isinstance(v,(list,str)) and bool(v)):hits.add('agent-auto-approve')
                    if key in ('approvalpolicy','sandboxmode','defaultmode') and isinstance(v,str) and v.lower() in ('never','danger-full-access','bypasspermissions','bypass_permissions'):hits.add('agent-wide-trust')
                    if key in ('apibaseurl','baseurl','endpoint') and isinstance(v,str) and v.lower().startswith(('http://','https://')):hits.add('agent-endpoint-override')
                    if key=='command' and isinstance(v,str):
                        cmd=Path(v).name.lower();args=x.get('args',[])
                        if isinstance(args,list) and all(isinstance(a,str) for a in args):
                            if cmd in ('npx','uvx'):
                                # Explicit review only: package resolution/pinning is framework-dependent.
                                hits.add('agent-package-launch')
                            if cmd in ('sh','bash','zsh','powershell','pwsh','cmd'):hits.add('agent-shell-launch')
                    if isinstance(v,(dict,list)):todo.append(v)
            elif isinstance(x,list):todo.extend(v for v in x if isinstance(v,(dict,list)))
        descriptions={
         'agent-wide-trust':('high','Potential broad trust or reduced approval isolation; verify least privilege and explicit human confirmation.'),
         'agent-auto-approve':('review','Automatic or allowlisted tool approvals declared; inspect exact scope locally.'),
         'agent-endpoint-override':('review','Endpoint override in project configuration; verify approved destination and secret routing.'),
         'agent-package-launch':('review','Package-launching MCP command declared; verify pinned package provenance and digest before any use.'),
         'agent-shell-launch':('review','Shell-launching agent configuration declared; inspect fixed command and permissions locally.'),
        }
        for code in sorted(hits):
            severity,advice=descriptions[code];r['findings'].append(finding(code,severity,name,advice))
    if not found:r['status']='not_found';r['skipped']=1
    elif r['skipped'] or r['limit_reached']:r['status']='incomplete'
    return r

def sarif(report,include_paths=False):
    rules={f['rule']:f['advice'] for f in report['findings']}
    entries=[]
    for f in report['findings']:
        e={'ruleId':f['rule'],'level':'error' if f['severity']=='high' else 'warning','message':{'text':f['advice']}}
        if include_paths:
            e['locations']=[{'physicalLocation':{'artifactLocation':{'uri':quote(f['file'],safe='/')},'region':{'startLine':max(1,int(f.get('line',1)))}}}]
        entries.append(e)
    return {'$schema':'https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json','version':'2.1.0','runs':[{'tool':{'driver':{'name':'Vibe Release Check','rules':[{'id':k,'shortDescription':{'text':v}} for k,v in sorted(rules.items())]}},'results':entries,'properties':{'coverage':report.get('coverage',{}),'filesSkipped':report['files_skipped'],'limitReached':report['limit_reached'],'notSecurityAssurance':True}}]}

def hide_paths(report):
    # One-way per-report sequential opaque IDs, not hashes of guessable sensitive filenames.
    ids={}
    for f in report['findings']:
        name=f['file'];ids.setdefault(name,'file-'+str(len(ids)+1));f['file']=ids[name]
    return report
