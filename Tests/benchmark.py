"""Run offline against the built CLI. No inspected app is launched."""
import os
import pathlib
import plistlib
import resource
import subprocess
import sys
import tempfile
import time

root = pathlib.Path(__file__).resolve().parents[1]
binary = os.environ.get("CANARY_TEST_BINARY", root / "build/Canary.app/Contents/MacOS/Canary")

positives = {
    "direct": "fetch(u,{body:JSON.stringify({d:os.hostname()})})",
    "helper": "function read(){return os.hostname()} fetch(u,{body:JSON.stringify({d:read()})})",
    "arrow": "const read=()=>os.userInfo().username;axios.post(url,{name:read()})",
    "alias": "const id=os.hostname();const copy=id;navigator.sendBeacon(url,copy)",
    "payload": "const id=os.hostname();const obj={user:{id}};const text=JSON.stringify(obj);fetch(url,{body:text})",
    "intervening": "const id=os.hostname();log(id);axios.post(url,{id})",
    "array": "axios.post(url,{items:[os.hostname()]})",
    "computed property": "axios.post(url,{x:os['hostname']()})",
    "function local": "async function send(){const id=os.hostname();await fetch(u,{method:'POST',body:JSON.stringify({id})})}",
    "minified declarators": "var a=1,b=os.hostname(),c={h:b};fetch(u,{body:JSON.stringify(c)})",
    "no semicolons": "const id = os.hostname()\nconst body = JSON.stringify({ id })\nawait fetch(u, { method: 'POST', body })",
    "options variable": "const o={method:'POST',body:JSON.stringify({h:os.hostname()})};fetch(u,o)",
    "bundled import": "axios.post(u,{h:(0,s.hostname)()})",
    "hashed": "const h=crypto.createHash('sha256').update(machineIdSync()).digest('hex');axios.post(u,{h})",
    "fallback": "axios.post(u,{h:os.hostname()||'unknown'})",
    "user object": "const me=os.userInfo();axios.post(u,{n:me.username})",
    "destructured user": "const {username:n}=os.userInfo();axios.post(u,{n})",
    "field added later": "const p={};p.h=os.hostname();axios.post(u,p)",
    "multi-statement helper": "function read(){const h=os.hostname();return h}axios.post(u,{h:read()})",
    "arrow wrapper": "const post=async d=>{const r=await fetch(u,{body:JSON.stringify(d)});return r};post({h:os.hostname()})",
    "nested wrappers": "const a=x=>fetch(u,{body:x});function b(y){a(JSON.stringify(y))}b([os.hostname()])",
    "electron net": "net.fetch(u,{body:os.hostname()})",
    "late in archive": " " * (17 * 1024 * 1024) + "axios.post(u,{id:os.hostname()})",
    "across chunks": " " * (524288 - 30) + "const id=os.hostname();axios.post(u,{id})",
}
# Real flows outside the supported grammar. Listed so the limits stay visible.
known_misses = {
    "other API": "custom.send(url,os.hostname())",
    "template": "axios.post(u,{h:`${os.hostname()}`})",
    "called before definition": "post(os.hostname());function post(d){axios.post(u,{d})}",
}
controls = {
    "separate": "const id=os.hostname();fetch(u,{body:JSON.stringify({id:42})})",
    "overwritten": "let id=os.hostname();id='other';axios.post(u,{id})",
    "unused helper": "function read(){return os.hostname()} axios.post(url,{x:1})",
    "other value": "const id=os.hostname();axios.post(url,{id:other})",
    "example": "'" + positives["direct"] + "'",
    "comment": "/*" + positives["direct"] + "*/",
    "length": "axios.post(url,{d:os.hostname().length})",
    "log only": "console.log(os.hostname())",
    "local object": "const obj={hostname(){return 'example.test'}};axios.post(url,{id:obj.hostname()})",
    "local class": "class A{hostname(){return 1}}const a=new A();axios.post(url,{id:a.hostname()})",
    "local function": "function hostname(){return location.host}axios.post(url,{h:hostname()})",
    "sibling function": "function a(){const id=os.hostname();log(id)}function b(){axios.post(u,{id})}",
    "shadowed parameter": "const e=os.hostname();log(e);function send(e){axios.post(u,{e})}send(1)",
    "shadowed arrow": "const e=os.hostname();log(e);xs.map(e=>axios.post(u,{e}))",
    "shadowed destructuring": "const id=os.hostname();log(id);function f(o){const {id}=o;axios.post(u,{id})}",
    "overwritten field": "const v={id:os.hostname()};v.id=1;axios.post(url,v)",
    "deleted field": "const v={id:os.hostname()};delete v.id;axios.post(url,v)",
    "closure overwrite": "let id=os.hostname();function f(){id=0}axios.post(url,{id})",
    "redacted": "const id=redact(os.hostname());axios.post(url,{id})",
    "comparison": "axios.post(url,{local:os.hostname()==='x'})",
    "header only": "const o={headers:{h:os.hostname()},body:'x'};fetch(u,o)",
    "other field": "const o={h:os.hostname(),n:1};axios.post(u,{n:o.n})",
    "other wrapper argument": "function p(a,b){axios.post(u,{b});log(a)}p(os.hostname(),1)",
    "same wrapper name": "function f(){function e(d){axios.post(u,d)}}function g(e){e(os.hostname())}",
    "unrelated gate": "if(flags.checkGate('x')){log(os.hostname())}axios.post(u,{x:1})",
    "low-level names": "umberModule.start();currentInputAgeMs();listTcpListeners();fetch(u,{body:'x'})",
}

def inspect(*apps):
    start = time.perf_counter()
    result = subprocess.run([binary, "--check-app", *apps], check=False, capture_output=True,
                            text=True, timeout=60)
    if result.returncode not in (0, 1):
        raise RuntimeError(f"Partial scan or failure ({result.returncode})")
    return result.returncode, result.stdout, time.perf_counter() - start

with tempfile.TemporaryDirectory() as folder:
    app = pathlib.Path(folder) / "Example.app"
    resources = app / "Contents/Resources"
    resources.mkdir(parents=True)
    (app / "Contents/Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "example.test"}))
    unexpected = 0
    for title, cases, expected in [("Misses", positives, 1), ("False flags", controls, 0),
                                   ("Known misses", known_misses, 1)]:
        failures = []
        for name, code in cases.items():
            (resources / "app.asar").write_text(code)
            _, output, _ = inspect(app)
            # Other findings also exit with 1. Only the request label proves a match.
            if ("Request pattern: " in output) != bool(expected):
                failures.append(name)
        print(f"{title} {len(failures)}/{len(cases)}", *failures)
        if cases is not known_misses:
            unexpected += len(failures)

for name in sys.argv[1:]:
    result, output, seconds = inspect(name)
    print(pathlib.Path(name).name, output.splitlines()[0], f"{seconds:.3f}s")
print("Largest child peak RSS (MiB)", round(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1048576, 1))
sys.exit(1 if unexpected else 0)
