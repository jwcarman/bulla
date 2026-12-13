# Bulla example: the crypto-agility CLI

The demo from the talk **"Crypto you can change: getting ready for post-quantum without a
rewrite"** (Momentum Dev Conference, 2026), rebuilt on Bulla as an interactive command line.
The talk's version, [callibrity/crypto-agility](https://github.com/callibrity/crypto-agility),
hand-rolled its envelope and faked its key service. Here every envelope is a real Bulla
envelope, so the same story runs on a real library: start on one key, move new data to
post-quantum by changing one setting, keep reading everything written before, bring the old
records forward, retire the old key without stranding anything, and take an inventory.

It is plain Java with no framework: `bulla-core`, [JLine](https://jline.org) for the prompt,
and Jackson to write the CBOM. Only Bulla's public API is used.

## Run it

You need Java 25 and nothing else. From the repository root, build the Bulla modules once
(and again whenever Bulla's code changes), then start the prompt:

```bash
./mvnw -B install -DskipTests
./mvnw -q -pl examples/cli exec:java
```

The name in brackets is what new envelopes are sealed with. Tab completes commands, and the
algorithms, ciphers, schemes and record ids they take; the up arrow recalls earlier lines.

```
[LOCAL-HKDF-SHA256] > write Patient MRN-4471, dob 1984-02-11
  sealed record-0001: LOCAL-HKDF-SHA256 slot, AES-256-GCM, unsigned, 269 bytes

[LOCAL-HKDF-SHA256] > sign ML-DSA-65
  new envelopes are signed with ML-DSA-65 by writer-65-c15188 (deployment bulla-cli-demo)
  a reader now learns who wrote each record, not only which key opens it

[LOCAL-HKDF-SHA256 + ML-DSA-65] > use ML-KEM-768
  new envelopes get a ML-KEM-768 slot (kid kem768-ee9e1a); old ones keep opening, and refresh moves them

[ML-KEM-768 + ML-DSA-65] > read
  record-0001  opened with LOCAL-HKDF-SHA256, unsigned  -> Patient MRN-4471, dob 1984-02-11
  1 record opened
```

A single command also runs without the prompt, for example
`./mvnw -q -pl examples/cli exec:java -Dexec.args="cbom"`. Paths given to `seal-file` and
`open-file` are relative to the directory Maven was started from.

## The walkthrough

The talk's demo is a script you can play back. Start from a clean data directory:

```bash
rm -rf examples/cli/data
./mvnw -q -pl examples/cli exec:java -Dexec.args="--script examples/cli/docs/walkthrough.demo"
```

In a real terminal, press a key and the next command types itself out and runs, at the same
prompt and through the same code as when you type it. In an IDE's run window, press Enter
instead. Ctrl-D stops. `DEMO_TYPING=0` turns the typing effect off, and `DEMO_CPS` sets its
speed in characters per second (28 by default):

```bash
DEMO_TYPING=0 ./mvnw -q -pl examples/cli exec:java -Dexec.args="--script examples/cli/docs/walkthrough.demo"
```

[`docs/walkthrough.demo`](docs/walkthrough.demo) has a comment before each step. Write your
own scripts the same way: one command per line, `#` for comments. The story:

1. **A local key.** The first record is sealed with a local master key and AES-256-GCM.
   `show` draws its header, read without any key: Bulla's own `Envelope.header`.
2. **`use ML-KEM-768`, refused.** An ML-KEM key seals with a public key, so anyone holding it
   could write an envelope. Bulla requires writer signatures for such a key and refuses the
   configuration until there is a signer.
3. **`sign ML-DSA-65`, then `use ML-KEM-768`.** New records are post-quantum and signed. The
   old one still opens, under the same code: every key that sealed something stays configured.
4. **`use ChaCha20-Poly1305`.** The data cipher changes too. `list` shows what each header
   names, and opens every record to report its staleness: which records are out of date,
   why, and which operation fixes each.
5. **`refresh`.** Each stale record gets the fix its `Staleness` names: `rewrap`,
   `reencrypt` or `resign`. The first record is unsigned, and Bulla never vouches for who
   wrote a record on its own, so refresh leaves it. `attest` signs it on your word, with a
   reason that goes to Bulla's audit log, and the next `refresh` moves it.
6. **`retire LOCAL-HKDF-SHA256`.** Before forbidding a key algorithm, `retire` opens every
   record under the configuration that forbids it. Nothing needs the local key any more, so
   it is forbidden. Had a record still needed it, the key would have become decrypt-only
   instead (it opens, never seals) and the command would have named the records it would
   strand; `retire <alg> --force` forbids it anyway.
7. **`cbom`.** What is actually protecting the stored data? A CycloneDX 1.6 cryptographic
   bill of materials, written to `examples/cli/data/cbom.json`.

## Commands

| Command | What it does |
|---|---|
| `use [alg or cipher]` | Rebuilds the `Bulla` instance with a new seal key (`LOCAL-HKDF-SHA256`, `ML-KEM-768`, `ML-KEM-1024`) or data cipher (`AES-256-GCM`, `ChaCha20-Poly1305`). On its own, shows the current choice and the options. Envelopes sealed before keep opening |
| `sign [scheme or off]` | Signs new envelopes with `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`, bound to the deployment `bulla-cli-demo`, or stops signing |
| `write <text>` | Seals the text under `Context.of("record", <id>)` for a new record id, and stores the envelope |
| `read` | Opens every record, and says which key opened it and who wrote it |
| `list` | One line per record: cipher, key slots and signature from its header, size, and whether it is current or stale (and why) |
| `show [record]` | Draws a record's header field by field (format versions, cipher, frame size, each slot's algorithm and kid with a classical or post-quantum badge, the signature, the size). Nothing is decrypted |
| `refresh` | Opens each record and applies the fix its staleness names: rewrap, reencrypt or resign. Reports what it did and what is still stale |
| `attest <record> <reason>` | Signs an unsigned record with the current signer, on your word; shows Bulla's audit record |
| `retire <alg> [--force]` | Forbids a key algorithm, or makes it decrypt-only while records still need it, naming them |
| `enable <alg>` | Brings a retired key algorithm back |
| `keys` | The keys and signers, their roles, public-key fingerprints, and how many records use each |
| `algorithms` | Every algorithm from `Bulla.configurationSummary()`, its role, whether it is quantum-safe, and how many records use it (`algs` for short) |
| `cbom` | Writes a CycloneDX 1.6 CBOM of the configuration and the stored headers to `data/cbom.json` |
| `seal-file <in> <out>` | Seals a file of any size as a stream, in constant memory. The sealed file is bound to its own name: rename it and it no longer opens |
| `open-file <in> <out>` | Opens a sealed file as a stream, every frame verified; a cut or altered file leaves no output |
| `help`, `exit` | The list, and the way out |

## Keys and data

On the first run the CLI generates its keys into `examples/cli/data/keys.properties`: a
local master key, an ML-KEM-768 and an ML-KEM-1024 key pair, and an ML-DSA-44, -65 and -87
signer. Records are kept beside them in `data/envelopes`, one text file each, so what one
session writes the next can read. The setup (`use`, `sign`, `retire`) is not saved: every
session starts on the local key with AES-256-GCM and no signatures. Delete `data/` for a
clean start.

**The key file is DEV ONLY.** It holds secrets in the clear (readable by you only, where the
file system allows), it is git-ignored, and nothing here prints it: public keys appear only
as fingerprints, from `Bulla.configurationSummary()`. A real deployment keeps its keys in a
KMS or a secrets manager and never on disk next to the data; see
[Where secrets live](../../docs/secrets.md).

## Honest notes

- **It starts on a local key, not RSA.** Bulla has no RSA, classical ECDH or HQC key
  wrapping, so the story the talk began with RSA starts here at a local symmetric key. That
  key is 256-bit symmetric and so not itself what a quantum computer threatens; `show` calls
  it classical because it is not one of the new post-quantum algorithms.
- **X-Wing** (a hybrid of ML-KEM-768 and X25519) arrives in Bulla 0.2.0.
- **The CBOM is a model, not a scan.** It is built from what this instance is configured
  with and what the stored headers say. Headers are read without a key, so they are
  unauthenticated: fine for an inventory, never for a security decision.

## Where to look

Everything is in `src/main/java/org/jwcarman/bulla/example/cli`. `Workspace` builds the
`Bulla` instance from a `Setup` (one immutable record per configuration change). The
commands are `SetupCommands` (`use`, `sign`), `StoreCommands` (`write`, `read`, `list`,
`show`), `RefreshCommand`, `AttestCommand`, `RetireCommand`, `InventoryCommands` (`keys`,
`algorithms`), `CbomCommand` and `FileCommands`. `Shell` dispatches a line; `Repl` and
`ScriptedRepl` put a terminal around it, and `Main` chooses between them.

The tests drive every command through the same shell, play the walkthrough end to end on a
virtual terminal, validate the CBOM against the CycloneDX 1.6 schema, check that no key
material reaches the screen or the CBOM, and seal and open a 112 MiB file in a JVM capped at
32 MiB of heap. The example is part of Bulla's build, so it always compiles against the
current code, but it is never published.
