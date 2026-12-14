#!/usr/bin/env python3
#
# Copyright © 2026 James Carman
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
"""Record a narrated walkthrough of the Bulla crypto-agility CLI.

Each scene is narration text plus the CLI commands typed while it plays. The narration's length
sets how long the scene holds, so voice and terminal stay in step. VHS records the real CLI; ffmpeg
lays the voice over it and adds the captions as a subtitle track.

    # once, from the repository root:  ./mvnw -B -q install -DskipTests
    python3 examples/cli/docs/video/make_video.py --silent     # captions only, no audio
    python3 examples/cli/docs/video/make_video.py              # macOS `say` voice
    TTS=elevenlabs ELEVENLABS_API_KEY=... ELEVENLABS_VOICE_ID=... python3 examples/cli/docs/video/make_video.py
    ELEVENLABS_MODEL=eleven_v4 TTS=elevenlabs ... python3 examples/cli/docs/video/make_video.py  # another model

Each run writes to its own folder, examples/cli/docs/video/out/runs/<date_time>/: bulla_demo.mp4
(voice + subtitle track), bulla_demo_captions_only.mp4 (no voice), bulla_demo.srt, the generated
bulla_demo.tape and settings.txt (the voice and pacing settings the run used).
Only the narration text is ever sent to a TTS service, and only when TTS=elevenlabs. Voice clips
are cached by a hash of their text, so a re-run pays only for changed lines.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
CLI = ROOT / "examples" / "cli"
OUT = HERE / "out"
AUDIO = OUT / "audio"
WORK = OUT / "work"
RUN = OUT / "runs" / datetime.now().strftime("%Y-%m-%d_%H%M%S")  # this run's videos
SILENT = "--silent" in sys.argv
TTS = os.environ.get("TTS", "say")

WIDTH, HEIGHT, FONT_SIZE = 1920, 1080, 22
TYPING = 0.07     # seconds per typed character: close to someone typing on stage
MIN_HOLD = 1.0    # seconds after a command before the narration moves on; its output stays up
MAX_TYPE = 2.0    # seconds a long command takes to type at most: longer ones type faster
VHS_PACE = 0.76   # VHS types this fraction of its stated time (measured on three renders)
TAIL = 2.0        # seconds of quiet after each scene's narration
PAUSE = 0.6       # seconds of silence between sentences: each sentence is voiced on its own
MODEL = os.environ.get("ELEVENLABS_MODEL", "eleven_multilingual_v2")  # eleven_v4 ignores SPEED
SPEED = 0.92      # ElevenLabs speaking speed: 1.0 is normal, 0.7 to 1.2 allowed
STABILITY = 0.5   # ElevenLabs: lower = more emotional range, and more artefacts (its default)
STYLE = 0.0       # ElevenLabs: exaggerates the voice's own speaking style (its default, off)
SAY_AS = {"Bulla": "Bulluh", "CBOM": "see-bom", "ML-KEM": "em el kem", "ML-DSA": "em el dee ess ay"}  # how the voice says a word the captions spell another way

# Scenes of beats: (narration, commands). A beat's commands are typed as its narration starts,
# so the voice and the screen stay together; a beat with no commands just holds the screen.
# Beats within a scene are PAUSE apart, scenes TAIL apart.
SCENES = [
    [("This is Bulla, an envelope-encryption library for Java built for crypto agility. "
      "That means you can change algorithms with a configuration change, "
      "without rewriting code or losing old data.", []),
     ("Our example is a records service for a clinic, where patient records have to stay private "
      "for decades.", []),
     ("Let's try the use command to see what new records are sealed with. Today, it's a local key.",
      ["use"])],
    [("A patient record comes in.", ["write Patient MRN-4471, dob 1984-02-11, dx hypertension"]),
     ("Bulla seals it in an envelope that names its own algorithms, right in the header.", []),
     ("Show reads that header without any key, and decrypts nothing.", ["show record-0001"])],
    [("Here's the problem. Anyone who copies these records today could open them once quantum "
      "computers arrive. So let's seal new records with ML-KEM, a post-quantum algorithm.",
      ["use ML-KEM-768-SHA256"]),
     ("Bulla refuses. With a public key, anyone could write a record, "
      "so readers need to know who wrote it.", [])],
    [("So we sign every new envelope with ML-DSA, and make the move again.",
      ["sign ML-DSA-65", "use ML-KEM-768-SHA256"]),
     ("The next patient's record is sealed to the ML-KEM public key, and signed.",
      ["write Patient MRN-4472, dob 1990-07-30, dx asthma"])],
    [("Let's compare the two envelopes.", ["show"]),
     ("The bars are drawn to scale: the ML-KEM ciphertext and the ML-DSA signature are the real "
      "cost of post-quantum crypto, while the data stays the same size.", [])],
    [("And the first record still opens, under the same code.", ["read"]),
     ("No migration window, no outage.", [])],
    [("While we're at it, let's change the data cipher too. It's one setting.",
      ["use ChaCha20-Poly1305-SHA256", "write Patient MRN-4473, dob 1975-12-02, dx diabetes"]),
     ("But the records we already have are still on the old crypto. Which ones, and why?",
      ["list"]),
     ("Bulla knows, for every record.", [])],
    [("Refresh brings them up to date, applying the fix each one needs: "
      "rewrap the key, re-encrypt the data, or re-sign.", ["refresh"]),
     ("All but one. The first record was written before we signed anything, "
      "and Bulla won't vouch for a writer on its own.", [])],
    [("A person does, with a reason that goes to the audit log.",
      ["attest record-0001 written before signing; checked against the source chart"]),
     ("Now refresh can move it, and every record is current.", ["refresh", "list"])],
    [("Nothing needs the old local key any more, so we retire it.", ["retire LOCAL-HKDF-SHA256"]),
     ("And every record still opens.", ["read"])],
    [("One question left, the one every auditor asks: what's actually protecting our patients' data?",
      []),
     ("Bulla answers with a CycloneDX cryptography bill of materials, a CBOM.", ["cbom"]),
     ("That's Bulla: crypto you can change.", [])],
]


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, **kw)


def duration(path):
    out = subprocess.check_output(
        ["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(path)])
    return float(out.decode())


def pronounced(text):
    """The narration with each SAY_AS word spelled the way the voice should say it."""
    for word, sound in SAY_AS.items():
        text = re.sub(rf"\b{word}\b", sound, text)
    return text


def sentences(text):
    """A scene's narration split into sentences, each voiced, placed and captioned on its own."""
    return [p for p in re.split(r"(?<=[.?!])\s+", text) if p]


def synth(text):
    """One sentence's voice clip, cached by everything that changes how it sounds."""
    voice = os.environ.get("ELEVENLABS_VOICE_ID", "")
    said = pronounced(text)
    key = hashlib.sha1(
        f"{TTS}|{voice}|{MODEL}|{SPEED}|{STABILITY}|{STYLE}|{said}".encode()).hexdigest()[:12]
    if TTS == "elevenlabs":
        clip = AUDIO / f"{key}.mp3"
        if not clip.exists():
            req = urllib.request.Request(
                f"https://api.elevenlabs.io/v1/text-to-speech/{voice}",
                data=json.dumps({"text": said, "model_id": MODEL,
                            "voice_settings": {"speed": SPEED, "stability": STABILITY,
                                               "style": STYLE}}).encode(),
                headers={"xi-api-key": os.environ["ELEVENLABS_API_KEY"],
                         "Content-Type": "application/json", "Accept": "audio/mpeg"})
            try:
                clip.write_bytes(urllib.request.urlopen(req).read())
            except urllib.error.HTTPError as e:
                sys.exit(f"ElevenLabs returned HTTP {e.code}: {e.read().decode()[:400]}\n"
                         "401 = bad or missing key; 404 = bad ELEVENLABS_VOICE_ID; 429 = plan limit.")
        return clip
    clip = AUDIO / f"{key}.aiff"
    if not clip.exists():
        run(["say", "-v", "Samantha", "-r", "170", "-o", str(clip), said])
    return clip


def srt_time(t):
    h, r = divmod(t, 3600)
    m, s = divmod(r, 60)
    return f"{int(h):02}:{int(m):02}:{int(s):02},{int(round((s % 1) * 1000)):03}"


def quote(text):
    """A VHS string literal; backticks avoid clashing with the quotes the commands use."""
    if "`" in text:
        sys.exit(f"a command may not contain a backtick: {text}")
    return f"`{text}`"


def launcher():
    """Writes a script that starts the CLI on a fresh data directory, outside Maven."""
    cp_file = WORK / "classpath.txt"
    run(["./mvnw", "-B", "-q", "-pl", "examples/cli", "dependency:build-classpath",
         f"-Dmdep.outputFile={cp_file}"], cwd=ROOT)
    jars = sorted((CLI / "target").glob("bulla-example-cli-*.jar"), key=lambda p: p.stat().st_mtime)
    if not jars:
        sys.exit("No CLI jar in examples/cli/target: run ./mvnw -B -q install -DskipTests first.")
    classpath = f"{jars[-1]}:{cp_file.read_text().strip()}"
    data = WORK / "data"
    shutil.rmtree(data, ignore_errors=True)
    script = WORK / "bulla"
    script.write_text(
        "#!/bin/sh\n"
        f"exec java --enable-native-access=ALL-UNNAMED -Dbulla.cli.data='{data}' "
        f"-cp '{classpath}' org.jwcarman.bulla.example.cli.Main\n")
    script.chmod(0o755)
    return script


def typing(commands):
    """How long a beat's commands take on screen: each typed, then its output held."""
    return sum(typed(c) + MIN_HOLD for c in commands)


def typed(command):
    """How long one command takes to type on screen: TYPING a character, never over MAX_TYPE."""
    return min(len(command) * TYPING, MAX_TYPE) * VHS_PACE


def place(lengths):
    """Each sentence's offset in its beat: one after another, PAUSE apart."""
    offsets, at = [], 0.0
    for length in lengths:
        offsets.append(at)
        at += length + PAUSE
    return offsets


def timeline(beats):
    """Each beat's start and the gap after it, from its sentences and commands.

    beats: (scene, commands, [(sentence, offset, length, clip)]) in order. A beat lasts as long
    as the longer of its narration and its commands; then PAUSE, or TAIL at a scene's end.
    """
    times, at = [], 0.0
    for i, (scene, commands, said) in enumerate(beats):
        speech = said[-1][1] + said[-1][2]
        span = max(speech, typing(commands))
        last = i + 1 == len(beats) or beats[i + 1][0] != scene
        gap = TAIL if last else PAUSE
        times.append((at, span, gap))
        at += span + gap
    return times


def tape(script, beats, times):
    """Builds the VHS tape: each beat's commands typed at its start, then held to its end."""
    lines = [
        f'Output "{RUN / "raw.mp4"}"',
        f"Set Width {WIDTH}", f"Set Height {HEIGHT}", f"Set FontSize {FONT_SIZE}",
        'Set Theme "Catppuccin Mocha"', "Set Padding 24", f"Set TypingSpeed {int(TYPING * 1000)}ms",
        # Clear the hidden launch line first, so the recording opens on the CLI's banner.
        "Hide", f"Type {quote('clear && ' + str(script))}", "Enter", "Wait+Screen /\\] >/", "Show",
    ]
    for (_, commands, _), (_, span, gap) in zip(beats, times):
        for command in commands:
            speed = round(typed(command) / VHS_PACE / len(command) * 1000)
            lines += [f"Type@{speed}ms {quote(command)}", "Enter", f"Sleep {MIN_HOLD:.2f}s"]
        lines.append(f"Sleep {span - typing(commands) + gap:.2f}s")
    lines += ["Sleep 1.5s", "Hide", "Type `exit`", "Enter"]
    return "\n".join(lines) + "\n"


def captions(beats, times):
    """One caption per sentence, shown while it is spoken and through the pause after it."""
    entries = []
    for (_, _, said), (start, _, _) in zip(beats, times):
        for text, offset, length, _ in said:
            entries.append((start + offset, start + offset + length + PAUSE, text))
    return "".join(f"{i + 1}\n{srt_time(a)} --> {srt_time(b)}\n{t}\n\n"
                   for i, (a, b, t) in enumerate(entries))


def main():
    if TTS == "elevenlabs" and not SILENT:
        if not os.environ.get("ELEVENLABS_API_KEY") or not os.environ.get("ELEVENLABS_VOICE_ID"):
            sys.exit("Set ELEVENLABS_API_KEY and ELEVENLABS_VOICE_ID first, for example:\n"
                     "  read -s ELEVENLABS_API_KEY; export ELEVENLABS_API_KEY")
    for d in (RUN, AUDIO, WORK):
        d.mkdir(parents=True, exist_ok=True)
    # Per beat: (scene, commands, [(sentence, offset, length, clip)]). Silent runs estimate
    # 14 characters a second.
    beats = []
    for scene, scene_beats in enumerate(SCENES):
        for text, commands in scene_beats:
            said = sentences(text)
            clips = [None if SILENT else synth(t) for t in said]
            lengths = [duration(c) if c else len(t) / 14 for c, t in zip(clips, said)]
            beats.append((scene, commands, list(zip(said, place(lengths), lengths, clips))))
    times = timeline(beats)

    body = tape(launcher(), beats, times)
    (RUN / "bulla_demo.tape").write_text(body)
    run(["vhs", str(RUN / "bulla_demo.tape")])
    raw = RUN / "raw.mp4"

    srt = RUN / "bulla_demo.srt"
    srt.write_text(captions(beats, times))
    subs = ["-i", str(srt), "-c:s", "mov_text", "-metadata:s:s:0", "language=eng"]
    run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(raw), *subs,
         "-map", "0:v", "-map", "1", "-c:v", "copy", str(RUN / "bulla_demo_captions_only.mp4")])
    if not SILENT:
        placed = [(clip, start + offset)
                  for (_, _, said), (start, _, _) in zip(beats, times)
                  for _, offset, _, clip in said]
        inputs, delays = [], []
        for i, (clip, at) in enumerate(placed):
            inputs += ["-i", str(clip)]
            delays.append(f"[{i + 2}:a]adelay={int(at * 1000)}|{int(at * 1000)}[a{i}]")
        mix = (";".join(delays) + ";" + "".join(f"[a{i}]" for i in range(len(placed)))
               + f"amix=inputs={len(placed)}:normalize=0[aout]")
        run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(raw), "-i", str(srt), *inputs,
             "-filter_complex", mix, "-map", "0:v", "-map", "[aout]", "-map", "1",
             "-c:v", "copy", "-c:a", "aac", "-c:s", "mov_text", "-metadata:s:s:0", "language=eng",
             str(RUN / "bulla_demo.mp4")])
    (RUN / "settings.txt").write_text(
        f"TTS={'none' if SILENT else TTS}\nvoice={os.environ.get('ELEVENLABS_VOICE_ID', '')}\nmodel={MODEL}\nSPEED={SPEED}\nSTABILITY={STABILITY}\n"
        f"STYLE={STYLE}\nPAUSE={PAUSE}\nTYPING={TYPING}\nMIN_HOLD={MIN_HOLD}\nMAX_TYPE={MAX_TYPE}\nTAIL={TAIL}\n")
    print("done:", ", ".join(p.name for p in sorted(RUN.glob("bulla_demo*"))), f"({duration(raw):.0f}s)")
    print("in", RUN)


if __name__ == "__main__":
    main()
