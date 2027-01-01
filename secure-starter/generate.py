"""Create a NEW local folder; never overwrite, install, contact or deploy anything."""
import argparse,os,re,sys
from pathlib import Path

# Explicit source allowlist. No filesystem copying of arbitrary files.
FILES=(
 '.env.example','.gitignore','README.md','package.json',
 'lib/server/boundary.mjs','lib/server/config.mjs',
 'app/api/secure-note/route.js','db/NEW_PROJECT_ONLY.sql',
 'docs/RELEASE_CHECKLIST.md','tests/boundary.test.mjs',
)
ROOT=Path(__file__).resolve().parent/'template'
DIR_FLAGS=os.O_RDONLY|os.O_DIRECTORY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_CLOEXEC',0)

def open_dir(path):
 """Traverse parent path from root with directory handles; refuse symlinks."""
 p=Path(path)
 if not p.is_absolute():raise ValueError('absolute path required')
 fd=os.open('/',DIR_FLAGS)
 try:
  for part in p.parts[1:]:
   if part in ('.','..'):raise ValueError('unsafe component')
   new=os.open(part,DIR_FLAGS,dir_fd=fd)
   os.close(fd);fd=new
  return fd
 except Exception:
  os.close(fd);raise

def create(target):
 raw=Path(target).expanduser()
 if '..' in raw.parts:raise ValueError('parent traversal refused')
 target=raw.absolute()
 if not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,63}',target.name):raise ValueError('invalid new directory name')
 # Pre-read exactly bundled templates before creating output.
 data={}
 for name in FILES:
  p=ROOT/name
  if p.is_symlink() or not p.is_file() or p.stat().st_size>1_000_000:raise ValueError('invalid template bundle')
  data[name]=p.read_bytes()
 parent=open_dir(target.parent)
 try:
  os.mkdir(target.name,mode=0o700,dir_fd=parent) # existing (including empty) is refused
  rootfd=os.open(target.name,DIR_FLAGS,dir_fd=parent)
  try:
   for name,content in data.items():
    parts=name.split('/');fd=os.dup(rootfd)
    try:
     for part in parts[:-1]:
      try:os.mkdir(part,mode=0o700,dir_fd=fd)
      except FileExistsError:pass
      new=os.open(part,DIR_FLAGS,dir_fd=fd);os.close(fd);fd=new
     out=os.open(parts[-1],os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600,dir_fd=fd)
     with os.fdopen(out,'wb') as handle:handle.write(content)
    finally:os.close(fd)
  finally:os.close(rootfd)
 finally:os.close(parent)
 return target

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('new_folder');a=p.parse_args()
 try:create(a.new_folder)
 except (OSError,ValueError):p.exit(2,'Generation refused or incomplete. Existing files were not overwritten. Inspect the new folder locally if created.\n')
 print('Created new source-only starter. No dependency install, database or deployment.')
 return 0
if __name__=='__main__':raise SystemExit(main())
