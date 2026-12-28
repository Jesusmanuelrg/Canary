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
    "other API": "custom.send(url,os.hostname())",
    "computed property": "axios.post(url,{x:os['hostname']()})",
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
    for title, cases, expected in [("Misses", positives, 1), ("False flags", controls, 0)]:
        failures = []
        for name, code in cases.items():
            (resources / "app.asar").write_text(code)
            result, _, _ = inspect(app)
            if result != expected:
                failures.append(name)
        print(f"{title} {len(failures)}/{len(cases)}", *failures)

for name in sys.argv[1:]:
    result, output, seconds = inspect(name)
    print(pathlib.Path(name).name, output.splitlines()[0], f"{seconds:.3f}s")
print("Largest child peak RSS (MiB)", round(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1048576, 1))
