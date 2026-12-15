# Bulla example: the crypto-agility CLI

The demo from the talk **"Crypto you can change: getting ready for post-quantum without a
rewrite"** (Momentum Dev Conference, 2026), rebuilt on Bulla as an interactive command line.
The talk's version, [callibrity/crypto-agility](https://github.com/callibrity/crypto-agility),
hand-rolled its envelope and faked its key service. Here every envelope is a real Bulla
envelope, so the same story runs on a real library: start on a local symmetric key, move new
data to ML-KEM by changing one setting (so a writer needs only a public key, from an
asymmetric algorithm that is also post-quantum), keep reading everything written before, bring
the old records forward, retire the old key without stranding anything, and take an
inventory.

It is plain Java with no framework: `bulla-core`, [JLine](https://jline.org) for the prompt,
and Jackson to parse and extend the library's CBOM. Only Bulla's public API is used. Every
record and sealed file is a raw kind (`Kind.raw()`): bytes under a context the CLI builds
itself, `Context.of("record", <id>)` or the file's name, so a sealer, an opener and a refresher
for it are all the CLI needs.

## Run it

You need Java 25 and nothing else. From the repository root, build the Bulla modules once
(and again whenever Bulla's code changes), then start the prompt:

```bash
./mvnw -B install -DskipTests
./mvnw -q -pl examples/cli exec:java
```

Running the jar with plain `java` instead of Maven, pass `--enable-native-access=ALL-UNNAMED`:
JLine reaches the terminal through Java's foreign function API, and the JVM warns otherwise.
(Maven's own JVM already allows it, so `exec:java` shows no warning.)

The name in brackets is what new envelopes are sealed with. Tab completes commands, and the
algorithms, ciphers, schemes and record ids they take; the up arrow recalls earlier lines.

```
[LOCAL-HKDF-SHA256] > write Patient MRN-4471, dob 1984-02-11
  sealed record-0001: LOCAL-HKDF-SHA256 slot, AES-256-GCM-SHA256, unsigned, 278 bytes

[LOCAL-HKDF-SHA256] > sign ML-DSA-65
  new envelopes are signed with ML-DSA-65 by writer-65-c15188 (bulla-cli.writer, deployment bulla-cli-demo)
  a reader now learns who wrote each record, not only which key opened it

[LOCAL-HKDF-SHA256 + ML-DSA-65] > use ML-KEM-768-SHA256
  new envelopes get a slot for ML-KEM-768-SHA256 (kid kem768-ee9e1a); old ones keep opening, and refresh moves them

[ML-KEM-768-SHA256 + ML-DSA-65] > read
  record-0001  opened with LOCAL-HKDF-SHA256, unsigned  -> Patient MRN-4471, dob 1984-02-11
  1 record opened
```

A single command also runs without the prompt, for example
`./mvnw -q -pl examples/cli exec:java -Dexec.args="cbom"`; it exits non-zero if the command
fails. Paths given to `seal-file` and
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

1. **A local key.** The first record is sealed with a local master key and AES-256-GCM-SHA256.
   `show` draws its header, read without any key: Bulla's own `Envelope.header()`.
2. **`use ML-KEM-768-SHA256`, refused.** An ML-KEM key seals with a public key, so anyone holding it
   could write an envelope. Bulla requires writer signatures for such a key and refuses the
   configuration until there is a signer.
3. **`sign ML-DSA-65`, then `use ML-KEM-768-SHA256`.** New records are sealed to an ML-KEM public
   key and signed. The point is not a stronger cipher (the 256-bit local key is already
   quantum-safe): a writer now needs only a public key, never the secret that opens
   everything, and the asymmetric algorithm that makes that possible is post-quantum. The old
   record still opens, under the same code: every key that sealed something stays configured.
4. **`use ChaCha20-Poly1305-SHA256`.** The data cipher changes too. `list` shows what each header
   names, and opens every record to report its staleness: which records are out of date,
   and why. Staleness says what is wrong, not what to do; `refresh` decides that.
5. **`refresh`.** Bulla's `Refresher` chooses the fixes from each record's staleness (rewrap,
   re-encrypt, re-sign) and applies them in one pass, and says what it did from the
   `RefreshOutcome`: `Current`, `Replaced` (updated, or partly updated with what is still stale
   and why) or `Blocked`; a record from a writer the kind doesn't accept throws
   `RejectedWriterException`. The first record is unsigned, and Bulla never endorses a
   record's writer on its own, so refresh leaves it (`UnsignedValue`). `endorse` signs it on
   your word through `Sealer.endorse`, with a reason
   that goes to Bulla's audit log, and shows that audit record on screen; the next `refresh`
   moves it.
6. **`sign ML-DSA-87`.** The signing key rotates. The CLI has one writer identity,
   `bulla-cli.writer`, whose key list grows: the new ML-DSA-87 key signs from now on, and the
   ML-DSA-65 key stays as an earlier key, so every record still opens. `list` shows them
   stale with `signer`, and `refresh` re-signs them with the new key, as the same writer.
7. **`retire LOCAL-HKDF-SHA256`.** Before forbidding a key algorithm, `retire` opens every
   record under the configuration that forbids it. Nothing needs the local key any more, so
   it is forbidden. Had a record still needed it, the key would have become decrypt-only
   instead (it opens, never seals) and the command would have named the records it would
   strand; `retire <alg> --force` forbids it anyway.
8. **`cbom`.** What is actually protecting the stored data? A CycloneDX 1.6 cryptographic
   bill of materials, written to `examples/cli/data/cbom.json`.

## Commands

| Command | What it does |
|---|---|
| `use [alg or cipher]` | Rebuilds the `Bulla` instance with a new seal key (`LOCAL-HKDF-SHA256`, `ML-KEM-768-SHA256`, `ML-KEM-1024-SHA256`) or data cipher (`AES-256-GCM-SHA256`, `ChaCha20-Poly1305-SHA256`). On its own, shows the current choice and the options. Envelopes sealed before keep opening |
| `sign [scheme or off]` | Signs new envelopes as the writer identity `bulla-cli.writer` with its `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` key, bound to the deployment `bulla-cli-demo`. A scheme it has no key for yet adds one, and the key that signed before stays as an earlier key, whose records are signer-stale until `refresh` re-signs them. `off` stops signing: the writer is then only verified, so its records open but can't be re-signed here, and a cipher change cannot re-encrypt them until you sign again |
| `write <text>` | Seals the text under `Context.of("record", <id>)` for a new record id, and stores the envelope |
| `read` | Opens every record, and says which key opened it and who wrote it |
| `list` | One line per record: cipher, key slots and signature from its header, size, and whether it is current or stale, with its `Staleness` reasons (`cipher`, `slot set`, `decrypt only key`, `signer`) |
| `show [record]` | Draws a record's header field by field (format versions, cipher, frame size, each slot's algorithm and kid with a `symmetric`, `post-quantum` or `classical` badge, the signature, the size), with a bar per slot field, wrapped key, signature and the data, one block per 128 bytes, so envelopes compare at a glance. Nothing is decrypted |
| `refresh [--drop-foreign]` | Refreshes each record with Bulla's `Refresher`, which applies every fix this setup can (rewrap, re-encrypt, re-sign) in one pass. Reports what it did, and for what is still stale the obstacle and what to do: endorse an unsigned record (`UnsignedValue`), sign as its writer again (`OutsideIdentity`), or drop slots for keys the CLI doesn't know (`ForeignSlots`, with `--drop-foreign`) |
| `endorse <record> <reason>` | Signs an unsigned record with the current signer, on your word (`Sealer.endorse`), and shows the audit record Bulla logs for it. A record that is already signed has nothing to endorse |
| `retire <alg> [--force]` | Forbids a key algorithm, or makes it decrypt-only while records still need it, naming them |
| `enable <alg>` | Brings a retired key algorithm back |
| `keys` | The keys and the writer identity's keys, their roles (`seal`, `earlier`, `verify`), public-key fingerprints, and how many records use each |
| `algorithms` | Every algorithm from `Bulla.summary()`, its role, its kind (symmetric, post-quantum or classical), and how many records use it (`algs` for short) |
| `cbom` | Writes a CycloneDX 1.6 CBOM of the configuration and the stored headers to `data/cbom.json` |
| `seal-file <in> <out>` | Seals a file of any size as a stream, in constant memory. The sealed file is bound to its own name: rename it and it no longer opens. Replacing a file keeps its permissions; a new output is readable by its owner only |
| `open-file <in> <out>` | Opens a sealed file as a stream, every frame verified; a cut or altered file leaves no output |
| `help`, `exit` | The list, and the way out |

Both file commands write to a temporary file beside the output and move it into place only
when the whole file is done, so a failure leaves no partial file and never touches a file that
was already there; and they refuse an output that is the input under another name (a link, or
another case on a case-insensitive file system).

## Keys and data

On the first run the CLI generates its keys into `examples/cli/data/keys.properties`: a
local master key, an ML-KEM-768 and an ML-KEM-1024 key pair, and an ML-DSA-44, -65 and -87
key for the writer identity. Records are kept beside them in `data/envelopes`, one text file each, so what one
session writes the next can read. The setup (`use`, `sign`, `retire`, and the writer's key list) is kept in
`data/setup.properties`, algorithm names only, so the next session starts where this one
ended and says so; otherwise a new session would start on the local key, unsigned, and
`refresh` would move every record back. Delete `data/` for a clean start. The data directory
gets its own `.gitignore`, wherever it is.

**The key file is DEV ONLY.** It holds secrets in the clear (readable by you only, where the
file system allows), it is git-ignored, and nothing here prints it: public keys appear only
as fingerprints, from `Bulla.summary()`. A real deployment keeps its keys in a
KMS or a secrets manager and never on disk next to the data; see
[Where secrets live](../../docs/secrets.md).

## Honest notes

- **It starts on a local key, not RSA.** Bulla has no RSA or classical ECDH key wrapping,
  so the story the talk began with RSA starts here at a local symmetric key. That key is
  256-bit symmetric, which a quantum computer does not break, so `show` calls it
  `symmetric`; `classical` is kept for classical asymmetric algorithms, and the CLI uses none.
  Moving to ML-KEM is about who holds a secret, not about quantum safety.
- **Not every algorithm is here.** The CLI offers core's SHA-256 suites only: not the
  SHA-384 suites of the [CNSA 2.0 profile](../../docs/cnsa.md), nor X-Wing (a hybrid of
  ML-KEM-768 and X25519) and HQC from `bulla-bouncycastle`.
- **The CBOM is a model, not a scan.** It is built from what this instance is configured
  with and what the stored headers say. Headers are read without a key, so they are
  unauthenticated: fine for an inventory, never for a security decision.

## Where to look

Everything is in `src/main/java/org/jwcarman/bulla/example/cli`. `Workspace` builds the
`Bulla` instance from a `Setup` (one immutable record per configuration change), holds the raw
kind, and hands out its sealer, opener and refresher, which seal and open files streamed too; `DemoKeys` builds the writer
identity from the key list the setup names. The
commands are `SetupCommands` (`use`, `sign`), `StoreCommands` (`write`, `read`, `list`,
`show`), `RefreshCommand`, `EndorseCommand`, `RetireCommand`, `InventoryCommands` (`keys`,
`algorithms`), `CbomCommand` and `FileCommands`. `Shell` dispatches a line; `Repl` and
`ScriptedRepl` put a terminal around it, and `Main` chooses between them.

The tests drive every command through the same shell, play the walkthrough end to end on a
virtual terminal, validate the CBOM against the CycloneDX 1.6 schema, check that no key
material reaches the screen or the CBOM, and seal and open a 112 MiB file in a JVM capped at
32 MiB of heap. The example is part of Bulla's build, so it always compiles against the
current code, but it is never published.
