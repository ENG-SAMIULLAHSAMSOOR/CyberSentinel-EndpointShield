"""Operator-controlled containment for a dedicated local staging directory."""
from pathlib import Path
import os, stat, hashlib, json, uuid, sqlite3, re
from datetime import datetime, timezone

DEFAULT_ROOT=Path.home()/".endpointshield"/"quarantine-v1"
LIMIT=32*1024*1024
CAPACITY=200
MAX_TOTAL=512*1024*1024
NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._()-]{0,119}")
IDENT=re.compile(r"Q-[A-F0-9]{16}")
class Conflict(Exception):pass
def now():return datetime.now(timezone.utc).isoformat()
def safe_name(name):
    if not isinstance(name,str) or not NAME.fullmatch(name) or name.endswith((".", " ")) or name.split(".")[0].rstrip(" ").upper() in {"CON","PRN","AUX","NUL",*(f"COM{i}" for i in range(1,10)),*(f"LPT{i}" for i in range(1,10))}:
        raise ValueError("Use a simple staged filename, not a path")
    return name
def validate_text(v,limit):
    if not isinstance(v,str) or not v.strip() or len(v)>limit or any(ord(c)<32 and c not in "\r\n\t" for c in v):raise ValueError("A reason is required")
    return v.strip()
def inspect_node(path,kind):
    s=path.lstat()
    if stat.S_ISLNK(s.st_mode) or getattr(s,"st_file_attributes",0)&0x400:raise ValueError("Links and reparse points are not allowed")
    if kind=="dir" and not stat.S_ISDIR(s.st_mode):raise ValueError("Expected a directory")
    if kind=="file" and (not stat.S_ISREG(s.st_mode) or s.st_nlink!=1):raise ValueError("Only regular single-link files are supported")
    return s
def identity(s):return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)
def digest(path):
    s=inspect_node(path,"file")
    if s.st_size>LIMIT:raise ValueError("File exceeds 32 MiB")
    flags=os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_BINARY",0)
    h=hashlib.sha256()
    with os.fdopen(os.open(path,flags),"rb") as f:
        if identity(os.fstat(f.fileno()))!=identity(s):raise Conflict("File changed during inspection")
        total=0
        while True:
            b=f.read(128*1024)
            if not b:break
            total+=len(b)
            if total>LIMIT:raise Conflict("File grew beyond the limit")
            h.update(b)
        if identity(os.fstat(f.fileno()))!=identity(s):raise Conflict("File changed during inspection")
    if identity(inspect_node(path,"file"))!=identity(s):raise Conflict("File changed during inspection")
    return h.hexdigest(),s

class QuarantineStore:
    def __init__(self,root=DEFAULT_ROOT,lab=False):
        self.root=Path(root);self.inbox=self.root/"staging";self.vault=self.root/"vault";self.restored=self.root/"recovered";self.lab=lab
    def setup(self):
        self.root.mkdir(parents=True,exist_ok=True,mode=0o700)
        # Reject reparse points along the complete managed path.
        for p in [*self.root.parents,self.root]:inspect_node(p,"dir")
        for p in (self.inbox,self.vault,self.restored):
            p.mkdir(exist_ok=True,mode=0o700);inspect_node(p,"dir")
        db=self.root/"registry.sqlite3"
        if db.exists() or db.is_symlink():inspect_node(db,"file")
        c=sqlite3.connect(db,timeout=5)
        try:
            c.execute("CREATE TABLE IF NOT EXISTS items(id TEXT PRIMARY KEY, data TEXT NOT NULL)")
            c.commit()
            if os.name!="nt":os.chmod(db,0o600)
            return c
        except BaseException:c.close();raise
    def records(self,c):return [json.loads(r[0]) for r in c.execute("SELECT data FROM items ORDER BY rowid DESC")]
    def save(self,c,r):
        c.execute("INSERT OR REPLACE INTO items VALUES(?,?)",(r["id"],json.dumps(r,ensure_ascii=False)))
        c.commit()
    def event(self,c,r,state,reason):
        r["state"]=state;r["updated_at"]=now()
        r["history"].append({"time":r["updated_at"],"state":state,"reason":reason})
        self.save(c,r)
    def list(self):
        c=self.setup()
        try:
            files=[]
            for p in sorted(self.inbox.iterdir(),key=lambda x:x.name.casefold())[:500]:
                try:
                    safe_name(p.name);s=inspect_node(p,"file")
                    if s.st_size<=LIMIT:files.append({"name":p.name,"size":s.st_size})
                except (OSError,ValueError):continue
            rows=self.records(c)
            return {"source":"local_quarantine","lab":self.lab,"staging":str(self.inbox),"recovered":str(self.restored),"files":files,"items":rows,"max_file_bytes":LIMIT,"capacity":CAPACITY,"max_total_bytes":MAX_TOTAL}
        finally:c.close()
    def read_item(self,c,ident):
        if not isinstance(ident,str) or not IDENT.fullmatch(ident):raise ValueError("Invalid containment ID")
        row=c.execute("SELECT data FROM items WHERE id=?",(ident,)).fetchone()
        if not row:raise ValueError("Item not found")
        r=json.loads(row[0])
        if r.get("id")!=ident:raise Conflict("Registry inconsistency")
        return r
    def vault_path(self,r):
        p=self.vault/r["id"];inspect_node(p,"dir");return p/"evidence.bin"
    def mutate(self,q):
        if not isinstance(q,dict):raise ValueError("Expected JSON object")
        c=self.setup()
        try:
            op=q.get("op")
            if op=="inspect":
                name=safe_name(q.get("name"));h,s=digest(self.inbox/name)
                return {"name":name,"sha256":h,"size":s.st_size,"modified_ns":str(s.st_mtime_ns)}
            if op=="contain":
                name=safe_name(q.get("name"));reason=validate_text(q.get("reason"),1000)
                if q.get("confirm")!="CONTAIN":raise ValueError("Explicit containment confirmation required")
                h,s=digest(self.inbox/name)
                if q.get("sha256")!=h or q.get("modified_ns")!=str(s.st_mtime_ns):raise Conflict("File changed; inspect again")
                rows=self.records(c)
                if len(rows)>=CAPACITY or sum(r["size"] for r in rows)+s.st_size>MAX_TOTAL:raise ValueError("Vault capacity reached")
                ident="Q-"+uuid.uuid4().hex[:16].upper()
                target=self.vault/ident;target.mkdir(mode=0o700)
                r={"id":ident,"name":name,"size":s.st_size,"sha256":h,"created_at":now(),"updated_at":now(),"state":"pending","reason":reason,"case_ref":validate_text(q.get("case_ref") or "Unassigned",100),"history":[]}
                self.event(c,r,"pending","Containment intent recorded")
                try:
                    if identity(inspect_node(self.inbox/name,"file"))!=identity(s):raise Conflict("File changed before containment")
                    os.rename(self.inbox/name,target/"evidence.bin")
                    if os.name!="nt":os.chmod(target/"evidence.bin",0o600)
                    if digest(target/"evidence.bin")[0]!=h:raise Conflict("Vault integrity mismatch")
                except (OSError,ValueError,Conflict):
                    self.event(c,r,"review","Containment incomplete or file changed; inspect managed folders manually");raise Conflict("Containment not verified; review registry")
                self.event(c,r,"contained","Staged file moved into vault; SHA-256 verified")
                return r
            r=self.read_item(c,q.get("id"))
            if len(r["history"])>=200:raise ValueError("History capacity reached; review and export the record")
            if op=="verify":
                try:actual=digest(self.vault_path(r))[0];ok=actual==r["sha256"]
                except (OSError,ValueError,Conflict):ok=False
                if not ok:self.event(c,r,"review","Vault digest unavailable or mismatch")
                else:self.event(c,r,r["state"],"Vault SHA-256 verified")
                return r
            if op=="restore":
                if r["state"]!="contained":raise Conflict("Only verified contained items may be recovered")
                if q.get("confirm")!="RESTORE":raise ValueError("Explicit recovery confirmation required")
                reason=validate_text(q.get("reason"),1000)
                src=self.vault_path(r);h,s=digest(src)
                if h!=r["sha256"]:self.event(c,r,"review","Recovery blocked by integrity mismatch");raise Conflict("Vault digest mismatch")
                # Recovered files are deliberately inert-named, never overwrite an existing file.
                dst=self.restored/(r["id"]+".recovered.bin")
                self.event(c,r,"recovery_pending",reason)
                try:
                    with src.open("rb") as f, dst.open("xb") as out:
                        n=0
                        while True:
                            b=f.read(128*1024)
                            if not b:break
                            n+=len(b)
                            if n>LIMIT:raise Conflict("Recovery exceeds size bound")
                            out.write(b)
                        out.flush();os.fsync(out.fileno())
                    if os.name!="nt":os.chmod(dst,0o600)
                    if digest(dst)[0]!=h:raise Conflict("Recovered copy digest mismatch")
                except (OSError,ValueError,Conflict):
                    # Never remove a pre-existing destination; leave interrupted output for review.
                    self.event(c,r,"review","Recovery incomplete; any partial output requires manual review")
                    raise Conflict("Recovery not verified; review registry")
                r["recovered_name"]=dst.name
                self.event(c,r,"recovered","Verified copy recovered; vault evidence retained")
                return r
            raise ValueError("Unknown quarantine operation")
        finally:c.close()
