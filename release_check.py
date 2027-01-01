#!/usr/bin/env python3
"""Read-only offline release preflight. Heuristics, not proof."""
import argparse,json,os,re,stat
from pathlib import Path
from release_extensions import artifact_check,agent_check,sarif,hide_paths,show_path
SKIP={'.git','node_modules','vendor','.venv','venv','dist','build','.next','__pycache__','coverage'}
EXT={'.py','.js','.jsx','.ts','.tsx','.json','.yaml','.yml','.toml','.ini','.conf','.sql','.sh','.html','.env','.tf','.rs','.go'}
LOCKS={'package-lock.json','pnpm-lock.yaml','yarn.lock','Cargo.lock','poetry.lock','uv.lock'}
MAX_BYTES=1048576
MAX_FILES=10000
MAX_FINDINGS=20000
MAX_TOTAL_BYTES=256*1024*1024
RULES=[
 ('private-key','high',r'-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----','Private key marker; remove from distributable source and rotate if exposed.'),
 ('token-shape','high',r'\b(?:sk-ant-|sk-proj-|ghp_|github_pat_)[A-Za-z0-9_-]{20,}','Credential-shaped literal; confirm and rotate real exposed secrets.'),
 ('credential-assignment','review',r'(?i)\b(?:api[_-]?key|secret[_-]?key|service[_-]?role[_-]?key|access[_-]?token|client[_-]?secret|password)\b[\s"\x27]*[:=]\s*["\x27][^"\x27\r\n]{12,}["\x27]','Possible embedded credential; distinguish secret tokens from public identifiers or placeholders.'),
 ('dotenv-secret','review',r'(?i)^\s*(?:export\s+)?(?:[A-Z0-9]+_)*(?:API_KEY|SECRET_KEY|PRIVATE_KEY|SERVICE_ROLE_KEY|ACCESS_TOKEN|CLIENT_SECRET|PASSWORD)\s*=\s*[^\s#].{7,}$','Potential credential assignment; do not publish actual environment files.'),
 ('public-env-secret','high',r'(?i)\b(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_)[A-Z0-9_]*(?:SECRET|PASSWORD|PRIVATE_KEY|SERVICE_ROLE|ADMIN_TOKEN)[A-Z0-9_]*\s*=','Potential server-only credential in client-exposed environment variable.'),
 ('public-env-key','review',r'(?i)\b(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_)[A-Z0-9_]*(?:API_KEY|TOKEN|KEY)[A-Z0-9_]*\s*=','Review whether the client-exposed key is intentionally publishable and scoped.'),
 ('unsafe-debug','review',r'(?i)\bdebug\b["\x27]?\s*[:=]\s*(?:true|1)\b','Verify debug mode is disabled in production.'),
 ('wildcard-bind','review',r'(?i)(?:\bhost\b["\x27]?\s*[:=]\s*["\x27]?0\.0\.0\.0|--host\s+0\.0\.0\.0|--bind\s+0\.0\.0\.0)','Verify external binding is intentional and authenticated.'),
 ('cors-wildcard','review',r'(?i)(?:Access-Control-Allow-Origin|allow_origins|allowedOrigins|corsOrigins)["\x27]?\s*[:=]\s*(?:\[\s*)?["\x27]\*["\x27]','Verify intended origins, methods and credentials.'),
 ('rls-disabled','high',r'(?i)\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b','RLS explicitly disabled; verify access model.'),
 ('rls-permissive','review',r'(?i)\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)','Unconditional policy expression; check role, operation and isolation.'),
 ('storage-public','review',r'(?i)\b(?:public|public_read|publicRead|allowPublicAccess)\b["\x27]?\s*[:=]\s*true\b','Potential public object; verify visibility and data classification.'),
 ('auth-disabled','high',r'(?i)\b(?:disableAuth|disable_auth|skipAuth|skip_auth|authDisabled)\b["\x27]?\s*[:=]\s*true\b','Explicit authentication bypass option enabled; ensure production fail-closed.'),
]
RULES=[(a,b,re.compile(c),d) for a,b,c,d in RULES]
CHECKLIST=[
 ('Authentication and authorization','Verify protected routes, objects and actions server-side. Test anonymous, other-user and revoked access.'),
 ('RLS, tenancy, storage','Verify privileged keys server-only. Test every role and cross-tenant query/download; review public buckets and signed URL expiry.'),
 ('Secrets and environment','Distinguish public IDs from credentials. Inspect deployment environment and build artifacts; rotate exposures and review history separately.'),
 ('Dependencies','Review lockfile, provenance, licenses and vulnerability advisories with approved tooling. No advisory feed is fetched here.'),
 ('Signing and integrity','Verify artifact/installer signatures, signer, notarization or equivalent; compare published digest and source commit.'),
 ('Deployment and runtime','Verify HTTPS, restricted listeners, debug off, CORS, cookies, CSRF, rate limits, backups, rollback and safe log redaction.'),
 ('Operational response','Review access logs, retention, revoke sessions, rotate keys and test restore when warranted. No automatic changes.'),
]
def relevant(p):
    return p.name.startswith('.env') or p.name in LOCKS|{'Dockerfile','Makefile','requirements.txt'} or p.suffix.lower() in EXT
def safe_name(p):
    return show_path(str(p))
def scan(root,artifact=None,manifest=None,agents=False):
    root=Path(root).resolve(strict=True)
    if not root.is_dir():raise ValueError('Expected local directory')
    findings=[];scanned=skipped=total=0;limited=False;locks=set();errors=[]
    for d,dirs,files in os.walk(root,followlinks=False,onerror=lambda e:errors.append(1)):
        skipped+=sum(1 for k in dirs if k not in SKIP and (Path(d)/k).is_symlink())
        dirs[:]=sorted(k for k in dirs if k not in SKIP and not (Path(d)/k).is_symlink())
        for n in sorted(files):
            p=Path(d)/n
            if not relevant(p):continue
            if scanned+skipped>=MAX_FILES:limited=True;break
            try:
                pre=p.lstat()
                if not stat.S_ISREG(pre.st_mode) or pre.st_nlink!=1 or pre.st_size>MAX_BYTES:skipped+=1;continue
                if total+pre.st_size>MAX_TOTAL_BYTES:limited=True;break
                fd=os.open(p,os.O_RDONLY|os.O_NONBLOCK|getattr(os,'O_NOFOLLOW',0))
                with os.fdopen(fd,'rb') as f:
                    now=os.fstat(f.fileno())
                    if not stat.S_ISREG(now.st_mode) or now.st_nlink!=1 or (now.st_dev,now.st_ino)!=(pre.st_dev,pre.st_ino):skipped+=1;continue
                    raw=f.read(MAX_BYTES+1)
                    end=os.fstat(f.fileno())
                total+=len(raw)
                if len(raw)!=now.st_size or (now.st_size,now.st_mtime_ns)!=(end.st_size,end.st_mtime_ns) or len(raw)>MAX_BYTES or b'\x00' in raw:skipped+=1;continue
                text=raw.decode('utf-8');scanned+=1
                if n in LOCKS:locks.add(n)
            except (OSError,UnicodeError):skipped+=1;continue
            for i,line in enumerate(text.splitlines(),1):
                for code,severity,pattern,advice in RULES:
                    if pattern.search(line):
                        if len(findings)>=MAX_FINDINGS:limited=True;break
                        findings.append(dict(rule=code,severity=severity,file=safe_name(p.relative_to(root)),line=i,advice=advice))
                if limited:break
            if limited:break
        if limited:break
    source_skipped=skipped+len(errors)
    reports={'artifact':artifact_check(root,artifact,manifest) if artifact else {'status':'not_requested'},'agent_config':agent_check(root) if agents else {'status':'not_requested'}}
    coverage={'source':{'status':'incomplete' if source_skipped or limited else 'complete','files_checked':scanned,'skipped':source_skipped,'limit_reached':limited}}
    skipped=source_skipped
    for scope,extra in reports.items():
        additions=extra.get('findings',[])
        coverage[scope]={k:v for k,v in extra.items() if k!='findings'}
        skipped+=extra.get('skipped',0)
        limited=limited or extra.get('limit_reached',False)
        if len(findings)+len(additions)>MAX_FINDINGS:limited=True
        findings.extend(additions[:max(0,MAX_FINDINGS-len(findings))])
    return dict(schema=1,files_scanned=scanned,files_skipped=skipped,limit_reached=limited,findings=findings,coverage=coverage,lockfiles=sorted(locks),checklist=[dict(area=a,status='manual_review_required',action=b) for a,b in CHECKLIST],limitations='Offline heuristics only: no history, archive unpacking, runtime, infrastructure, vulnerability feed or actual authorization checks. Selected artifact checks do not prove live exposure. No findings is not proof of safety.')

def markdown(r):
    import html
    def esc(s):return html.escape(str(s)).replace('|','\\|').replace(chr(96),'\\'+chr(96)).replace('[','\\[').replace(']','\\]').replace('(','\\(').replace(')','\\)')
    lines=['# Vibe Release Check preflight','',r['limitations'],'',f"Scanned: {r['files_scanned']}; skipped: {r['files_skipped']}; limit reached: {r['limit_reached']}",'','Report contains relative paths/line numbers, not matched text. Treat reports as potentially sensitive.','','## Findings']
    for f in r['findings']:lines.append(f"- **{f['severity']} / {f['rule']}** — {esc(f['file'])}:{f['line']}. {f['advice']}")
    if not r['findings']:lines.append('- No heuristic matches; manual checks remain required.')
    lines+=['','## Scan coverage']
    for scope,c in r.get('coverage',{}).items():lines.append(f"- {scope}: {c['status']}"+(f"; manifest: {c['drift']}" if 'drift' in c else ''))
    lines+=['','## Manual release checks']
    for c in r['checklist']:lines.append(f"- [ ] **{c['area']}**: {c['action']}")
    lines+=['','Lockfiles observed: '+(', '.join(r['lockfiles']) or 'none (not necessarily an error)')]
    return '\n'.join(lines)+'\n'
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('repo',nargs='?',help='local source directory (not URL)')
    p.add_argument('--learn',action='store_true',help='synthetic-only beginner walkthrough; requires no repository')
    p.add_argument('--format',choices=('json','markdown','sarif'),default='markdown')
    p.add_argument('--fail-on-high',action='store_true')
    p.add_argument('--fail-on-incomplete',action='store_true',help='exit 2 for incomplete requested coverage')
    p.add_argument('--artifact',help='explicit relative directory selected as distributable artifact')
    p.add_argument('--artifact-manifest',help='relative expected SHA256 JSON manifest outside artifact')
    p.add_argument('--agent-config',action='store_true',help='review recognized project agent config only')
    p.add_argument('--redact-paths',action='store_true',help='use opaque IDs for local JSON/Markdown')
    p.add_argument('--sarif-local-paths',action='store_true',help='opt-in to relative SARIF locations; review privately before sharing')
    a=p.parse_args()
    if a.learn:
        if a.repo or a.artifact or a.artifact_manifest or a.agent_config or a.fail_on_high or a.fail_on_incomplete or a.redact_paths or a.sarif_local_paths or a.format=='sarif':
            p.error('--learn accepts no project or scan/action options; use markdown or JSON')
        from release_learning import lesson,markdown_learning
        r=lesson(scan)
        print(json.dumps(r,ensure_ascii=False,indent=2) if a.format=='json' else markdown_learning(r))
        return 0
    if not a.repo:p.error('a local repository is required unless --learn is selected')
    if a.artifact_manifest and not a.artifact:p.error('--artifact-manifest requires --artifact')
    if a.sarif_local_paths and (a.format!='sarif' or a.redact_paths):p.error('--sarif-local-paths requires SARIF and cannot be combined with --redact-paths')
    try:r=scan(a.repo,a.artifact,a.artifact_manifest,a.agent_config)
    except (OSError,ValueError,RecursionError):p.exit(2,'Unable to scan requested local directory.\\n')
    if a.redact_paths:hide_paths(r)
    if a.format=='sarif':print(json.dumps(sarif(r,a.sarif_local_paths),ensure_ascii=False,indent=2))
    else:print(json.dumps(r,ensure_ascii=False,indent=2) if a.format=='json' else markdown(r))
    if a.fail_on_incomplete and (r['files_skipped'] or r['limit_reached']):return 2
    return int(a.fail_on_high and any(f['severity']=='high' for f in r['findings']))
if __name__=='__main__':raise SystemExit(main())
