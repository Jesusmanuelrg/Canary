"""Check that every boom in Canary.mp4 starts on the frame where the picture changes."""
import json, os, subprocess
import numpy as np
from scipy.signal import fftconvolve
from scipy.io import wavfile
os.chdir(os.path.dirname(os.path.abspath(__file__)))
cue = json.load(open("cues.json")); F = "Canary.mp4"
raw = lambda *a: subprocess.run(["ffmpeg", "-v", "error", "-i", F, *a, "-"], check=True, capture_output=True).stdout
v = np.frombuffer(raw("-vf", "scale=320:180", "-pix_fmt", "gray", "-f", "rawvideo"), np.uint8).reshape(-1, 180, 320).astype(float)
a = np.frombuffer(raw("-ac", "2", "-ar", "48000", "-f", "s16le"), np.int16).reshape(-1, 2).astype(float) / 32768
print("frames", len(v), "audio samples", len(a), "expected", cue["frames"], cue["frames"] * 800)
assert len(v) == cue["frames"]
wav = lambda n: wavfile.read(f"build/{n}.wav")[1].astype(float) / 32768
master, hits = wav("music").mean(1), wav("hits").mean(1); m = a.mean(1)
def lag(x, ref, R=1200):                      # best alignment of ref inside x, in samples
    n = len(ref); seg = x[:n]; c = fftconvolve(seg, ref[::-1]); mid = n - 1
    return int(np.argmax(c[mid - R:mid + R + 1])) - R
off = lag(m, master); print("encoded audio offset vs master:", off, "samples"); assert abs(off) <= 48
diff = np.abs(np.diff(v, axis=0)).mean((1, 2))
for h in cue["booms"]:
    f = h["f"]; w = np.arange(f - 6, f + 7); vis = int(w[np.argmax(diff[w - 1])])
    s = np.abs(hits[(f - 6) * 800:(f + 7) * 800]); on = int(np.argmax(s > .01)) - 4800
    print(f"boom frame {f:4d}  picture change {vis:4d}  onset {(on + off) / 48:+.2f} ms  {h['what']}")
    assert vis == f and abs(on + off) < 400   # within half a frame
print("peak dBFS %.2f" % (20 * np.log10(np.abs(a).max())))
