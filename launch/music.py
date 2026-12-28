"""Original score and sound design for the Canary film, synthesized from scratch. Every hit comes from cues.json."""
import json, os
import numpy as np
from scipy.io import wavfile
from scipy.signal import butter, sosfilt, fftconvolve

here = os.path.dirname(os.path.abspath(__file__))
cue = json.load(open(f"{here}/cues.json"))
SR = 48000
SPF = SR // cue["fps"]            # exactly 800 samples per frame
N = cue["frames"] * SPF
BEAT = cue["beat"] * SPF
rng = np.random.default_rng(4)
hz = lambda m: 440 * 2 ** ((m - 69) / 12)
lp = lambda x, f: sosfilt(butter(2, f, fs=SR, output="sos"), x)
hp = lambda x, f: sosfilt(butter(2, f, "high", fs=SR, output="sos"), x)

def bus(): return np.zeros((N + SR, 2))
def put(b, at, x, g=1.0, pan=0.0):
    n = min(len(x), len(b) - at)
    a = (pan + 1) * np.pi / 4
    b[at:at + n, 0] += x[:n] * g * np.cos(a) * 1.414
    b[at:at + n, 1] += x[:n] * g * np.sin(a) * 1.414
def fade(x, n):
    x[-n:] *= np.linspace(1, 0, n); return x

def felt(m, dur=2.4, bright=1.0):
    t = np.arange(int(dur * SR)) / SR; f = hz(m); x = 0
    for k, a in enumerate([1, .42, .17, .08, .035], 1):
        x = x + a * bright ** (k - 1) * np.sin(2 * np.pi * f * k * (1 + .0002 * k * k) * t) * np.exp(-t * (1.6 + .9 * k) * (f / 330) ** .4)
    return fade(x * np.minimum(1, t / .004), 2000)
def pad(notes, dur):
    t = np.arange(int(dur * SR)) / SR; ch = []
    for side in (0, 1):
        x = 0
        for m in notes:
            for d in (-5, 4):
                f = hz(m + (d + side * 2) / 100); ph = rng.random() * 6.28
                for k in range(1, 7): x = x + np.sin(2 * np.pi * f * k * t + ph * k) / k ** 1.7
        ch.append(lp(x, 1100))
    env = np.minimum(1, t / .5) * np.minimum(1, (dur - t) / .7)
    return np.stack(ch, 1) * env[:, None]
def boom():
    t = np.arange(int(1.6 * SR)) / SR
    ph = 2 * np.pi * np.cumsum(44 + 62 * np.exp(-t * 26)) / SR
    body = np.sin(ph) * np.exp(-t * 3.6)
    knock = lp(rng.standard_normal(len(t)), 900) * np.exp(-t * 85) * .55
    return fade((np.tanh(1.5 * body) / 1.2 + knock) * np.minimum(1, t / .0012), 4000)
def tick():
    t = np.arange(int(.06 * SR)) / SR
    return hp(rng.standard_normal(len(t)), 6500) * np.exp(-t * 95)
def chirp(f0, f1, d=.085):
    t = np.arange(int(d * SR)) / SR
    f = f0 + (f1 - f0) * np.sin(np.pi * t / d) + 90 * np.sin(2 * np.pi * 42 * t)
    return np.sin(2 * np.pi * np.cumsum(f) / SR) * np.sin(np.pi * t / d) ** 1.5

# 100 BPM in D: one chord per bar, nine bars and a two-beat tail.
CH = [([59, 62, 66], 35), ([55, 59, 62, 66], 43), ([54, 57, 62, 64], 38), ([52, 57, 59, 61], 45),
      ([54, 57, 59, 62], 47), ([55, 59, 62, 69], 43), ([55, 59, 62, 64], 40), ([55, 59, 62, 69], 43), ([54, 57, 62, 64], 38)]
music, dry, hits = bus(), bus(), bus()
for i, (notes, root) in enumerate(CH):
    at = i * 4 * BEAT; beats = 6 if i == 8 else 4
    p = pad(notes, beats * BEAT / SR + (.5 if i < 8 else 0))
    n = min(len(p), len(music) - at); music[at:at + n] += p[:n] * (.010 if i == 0 else .017)
    if i:
        t = np.arange(int(beats * BEAT * .96)) / SR
        b = (np.sin(2 * np.pi * hz(root) * t) + .3 * np.sin(4 * np.pi * hz(root) * t)) * np.exp(-t * .9) * np.minimum(1, t / .03)
        put(dry, at, fade(b, 3000), .10)
    if 0 < i < 7:                    # soft eighth-note figure
        arp = [notes[j % len(notes)] + 12 + (12 if j in (3, 6) else 0) for j in (0, 2, 1, 3, 2, 1, 3, 2)]
        for j, m in enumerate(arp):
            if i == 1 and j < 4 or i == 6 and j % 2: continue
            put(music, at + j * BEAT // 2, felt(m, 1.8, .7), .042 * (1.15 if j % 4 == 0 else .85), -.35 if j % 2 else .35)
    if 2 <= i <= 5:
        for j in range(8): put(dry, at + j * BEAT // 2, tick(), .012 if j % 2 else .006, .2)
for f, m in zip(cue["words"], (66, 69, 73)): put(music, f * SPF, felt(m), .13); put(music, f * SPF, felt(m - 12), .06)
for f, m in zip(cue["taps"], (81, 78, 78, 81)): put(music, f * SPF, felt(m), .075)
for f, m in zip(cue["spikes"], (74, 78, 81)): put(music, f * SPF, felt(m, 1.6), .12); put(dry, f * SPF, tick(), .03)
for m, g in ((62, .12), (69, .09), (74, .08), (78, .06)): put(music, 1152 * SPF, felt(m, 3.5), g)
for f in cue["chirps"]:
    for k, (a, b) in enumerate(((3100, 3700), (3500, 4200), (3300, 3900))): put(music, f * SPF + int(k * .1 * SR), chirp(a, b), .022, .15)
duck = np.ones(N + SR)
for h in cue["booms"]:
    at = h["f"] * SPF; put(hits, at, boom(), .40 * h["g"])
    n = int(.5 * SR); duck[at:at + n] = np.minimum(duck[at:at + n], 1 - .35 * np.exp(-np.arange(n) / SR * 9))

ir_t = np.arange(int(2.2 * SR)) / SR
ir = np.stack([lp(hp(rng.standard_normal(len(ir_t)), 250), 5200) * np.exp(-ir_t * 3.1) for _ in (0, 1)], 1)
ir /= np.sqrt((ir ** 2).sum(0))
wet = np.stack([fftconvolve(music[:, c] + .12 * hits[:, c], ir[:, c])[:N + SR] for c in (0, 1)], 1)
mix = ((music + .42 * wet + dry) * duck[:, None] + hits)[:N]
mix[-int(.9 * SR):] *= (np.cos(np.linspace(0, np.pi, int(.9 * SR))) * .5 + .5)[:, None]
mix = np.tanh(mix * 1.0 / np.abs(mix).max() * .95)
mix *= 10 ** (-1.5 / 20) / np.abs(mix).max()
os.makedirs(f"{here}/build", exist_ok=True)
wavfile.write(f"{here}/build/music.wav", SR, (mix * 32767).astype(np.int16))
wavfile.write(f"{here}/build/hits.wav", SR, (hits[:N] * 32767).astype(np.int16))
