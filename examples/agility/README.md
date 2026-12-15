# Bulla example: crypto agility

A service moves its records from a key in OpenBao Transit to a key in an HSM, by configuration
alone, without re-encrypting any data and without a moment when an old record can't be read.
The HSM is a SoftHSM token inside the application's image; OpenBao runs in dev mode beside it.
You need only Docker.

The application is small: `POST /records` seals a line of text and stores it, `GET /records/{id}`
opens one, `GET /records` lists every record with the keys its slots are for and whether Bulla
reports it stale, and `POST /migrate` rewraps every stale record onto the current keys. The code is
in `src/main/java`: `RecordStore` declares what a record is, once, as a kind (text, bound to its
id); `RecordController` seals and opens through a sealer and an opener for it, and `Migration`
sweeps with a refresher, switching over each refresh's outcome.

Each stage is a Spring profile, in `src/main/resources`, so each step of the move is a file you
can diff:

| Stage | Profile | Seals with | Opens with |
|---|---|---|---|
| 1 | `application-openbao.yml` | OpenBao | OpenBao |
| 2 | `application-moving.yml` | the HSM | the HSM, and OpenBao (`decrypt-only`) |
| 3 | `application-hsm.yml` | the HSM | the HSM; OpenBao is forbidden |

The `STAGE` environment variable picks the stage, and it starts at `openbao`. This is Bulla's [key lifecycle](../../docs/concepts/key-rotation.md):
add the new key, make the old one `decrypt-only`, rewrap what is stale, then forbid the old key.

Both keys are generated where they live: the Transit key inside OpenBao, and the HMAC key on the
token, sensitive and never extractable. Neither ever leaves. The OpenBao root token and the
token's PINs are fixed in `compose.yaml` and marked DEV ONLY: never use them anywhere else.

## Run it

From the repository root:

```bash
cd examples/agility
docker compose up --build -d --wait
```

The first build compiles Bulla and the example inside Docker, so it takes a few minutes. On its
first start the app makes the SoftHSM token and its key, on the `tokens` volume, so they survive
every restart below. The records are on the `records` volume.

> [!NOTE]
> Records written by an earlier version of this example don't open: a record's kind now puts its
> purpose in the context, so a record sealed without it no longer authenticates. If the `records`
> volume still holds such records, run `docker compose down -v` first to clear them.

The commands below use `curl`. Those that read the CBOM use [`jq`](https://jqlang.org/) to pick
out the keys; without it, `grep -o '"bulla:custody"[^}]*'` shows each key's custody instead.

### Stage 1: OpenBao

`application-openbao.yml` configures one key, `openbao`, a Transit key, and seals with it.
Write two records:

```bash
curl -s -w '\n' -H 'Content-Type: text/plain' -d 'Ada Lovelace, account 1815' localhost:8080/records
curl -s -w '\n' -H 'Content-Type: text/plain' -d 'Alan Turing, account 1912' localhost:8080/records
curl -s -w '\n' localhost:8080/records
```

```json
{"id":"record-0001"}
{"id":"record-0002"}
[{"id":"record-0001","keys":["openbao"],"stale":false},{"id":"record-0002","keys":["openbao"],"stale":false}]
```

The CBOM, Bulla's CycloneDX inventory of what it uses, shows the one key, held in OpenBao:

```bash
curl -s localhost:8080/actuator/bulla/cbom | jq -c '.components[]
  | select(.cryptoProperties.assetType == "related-crypto-material")
  | {key: .name, state: .cryptoProperties.relatedCryptoMaterialProperties.state,
     custody: (.properties[] | select(.name == "bulla:custody") | .value)}'
```

```json
{"key":"openbao","state":"active","custody":"openbao"}
```

### Stage 2: moving

`application-moving.yml` against stage 1's profile, comments aside:

```diff
   seal:
-    keys: [ openbao ]
+    keys: [ hsm ]                               # new records are sealed with the HSM key
   keys:
     openbao:
       alg: OPENBAO-AES-256-GCM-SHA256
       kid: openbao
       key: transit/keys/agility
+      state: decrypt-only                       # opens old records, never seals; reported stale
+    hsm:
+      alg: PKCS11-SP800-108-HMAC-SHA256
+      kid: hsm                                  # stored in every slot; never change it
+      library: ${BULLA_PKCS11_LIBRARY}          # the token's PKCS#11 library (SoftHSM here)
+      slot: ${BULLA_PKCS11_SLOT}
+      key-label: agility-kek                    # the HMAC key on the token; it never leaves it
+      pin: ${BULLA_PKCS11_PIN}                  # DEV ONLY: the token's user PIN
```

The HSM key is added and seals everything new; the OpenBao key still opens what it sealed, but
no longer seals, and Bulla reports a record with a slot for it stale. Switch stages and restart
the app:

```bash
STAGE=moving docker compose up -d --wait app
```

The old records still open, and are stale; a new one goes to the HSM:

```bash
curl -s -w '\n' -H 'Content-Type: text/plain' -d 'Grace Hopper, account 1906' localhost:8080/records
curl -s -w '\n' localhost:8080/records
```

```json
{"id":"record-0003"}
[{"id":"record-0001","keys":["openbao"],"stale":true},{"id":"record-0002","keys":["openbao"],"stale":true},{"id":"record-0003","keys":["hsm"],"stale":false}]
```

The CBOM (the same command as above) now shows both keys, the OpenBao key deactivated:

```json
{"key":"openbao","state":"deactivated","custody":"openbao"}
{"key":"hsm","state":"active","custody":"pkcs11"}
```

Migrate. Each stale record is rewrapped: its slots are rebuilt for the HSM key, and its data key,
body and signature are kept byte for byte, so no data is re-encrypted. Each one is proved to open
in full before it is replaced, and keeps no slot for the old key:

```bash
curl -s -w '\n' -X POST localhost:8080/migrate
curl -s -w '\n' localhost:8080/records
```

```json
{"moved":2,"current":1,"failed":0}
[{"id":"record-0001","keys":["hsm"],"stale":false},{"id":"record-0002","keys":["hsm"],"stale":false},{"id":"record-0003","keys":["hsm"],"stale":false}]
```

Run it again and it moves nothing: `{"moved":0,"current":3,"failed":0}`.

### Stage 3: the HSM

`application-hsm.yml` against stage 2's, comments aside:

```diff
-  openbao:
-    address: ${BAO_ADDR:http://127.0.0.1:8200}
-    token: ${BAO_TOKEN}
   seal:
     keys: [ hsm ]
   keys:
-    openbao:
-      alg: OPENBAO-AES-256-GCM-SHA256
-      kid: openbao
-      key: transit/keys/agility
-      state: decrypt-only
     hsm:
       ...
+  forbid:
+    keys: [ openbao ]                           # by kid, not entry name: here they are the same
```

The OpenBao key is gone, and forbidden: a record with only a slot for it would be refused, not
opened. Switch stages, restart the app, and stop OpenBao to prove nothing needs it:

```bash
STAGE=hsm docker compose up -d --wait app
docker compose stop openbao
```

Every record opens:

```bash
curl -s -w '\n' localhost:8080/records/record-0001
curl -s -w '\n' localhost:8080/records/record-0002
curl -s -w '\n' localhost:8080/records/record-0003
```

```json
{"id":"record-0001","text":"Ada Lovelace, account 1815","keys":["hsm"],"stale":false}
{"id":"record-0002","text":"Alan Turing, account 1912","keys":["hsm"],"stale":false}
{"id":"record-0003","text":"Grace Hopper, account 1906","keys":["hsm"],"stale":false}
```

And the CBOM lists only the HSM key:

```json
{"key":"hsm","state":"active","custody":"pkcs11"}
```

Had you skipped the migration, `GET /records` would list each record still on OpenBao as
`{"id":"record-0001","error":"envelope could not be opened"}`, and the others as usual.

### Clean up

```bash
docker compose down -v
```

`-v` removes the token and the records. The image stays, as `agility-app`; `docker image rm
agility-app` removes it.

## How it runs

- **One network namespace.** Bulla's OpenBao client accepts plain `http` only to a loopback
  address. So OpenBao, its init step and the app share the network namespace of a `net` service
  that does nothing else, and the app reaches OpenBao at `http://127.0.0.1:8200`. `net` publishes
  the app's port, 8080, on the host's loopback only. Because the namespace isn't OpenBao's own,
  OpenBao can be stopped while the app runs.
- **OpenBao dev mode** keeps everything in memory: restarting it loses the Transit key, and with it
  every record not yet migrated. `openbao-init` enables Transit and creates the `agility` key.
- **The token.** `docker-entrypoint.sh` makes the SoftHSM token and generates its HMAC key with
  `pkcs11-tool` on first start, then finds the token's slot on every start and passes it to the
  application as `BULLA_PKCS11_SLOT`, with `BULLA_PKCS11_LIBRARY`.
- **The image** (`Dockerfile`) is built from the repository root, since the example is built
  against the repository's own Bulla modules. Its second stage is a Java 25 runtime with
  `softhsm2` and OpenSC's `pkcs11-tool`, running as an unprivileged user.

## The same moves with a cloud KMS

Only the keys change; the stages, the migration and the CBOM work the same. Not run here: each
needs an account, its credentials, and the module on the classpath (`bulla-aws-kms` or
`bulla-gcp-kms`). Moving from AWS KMS to Google Cloud KMS, the moving stage is:

```yaml
bulla:
  seal:
    keys:
      - gcp
  keys:
    aws:
      alg: AWS-KMS-AES-256-GCM-SHA256
      kid: arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab
      state: decrypt-only
    gcp:
      alg: GCP-KMS-AES-256-GCM-SHA256
      kid: projects/acme-prod/locations/us-east1/keyRings/bulla/cryptoKeys/kwk
```

The first stage is the `aws` key alone, sealing; the last is the `gcp` key alone, with the AWS
key forbidden by its kid:

```yaml
bulla:
  forbid:
    keys:
      - arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab
```

The CBOM's custody goes from `aws-kms` to `gcp-kms`. See [AWS KMS](../../docs/backends/aws-kms.md)
and [Google Cloud KMS](../../docs/backends/gcp-kms.md) for each key's settings and credentials.
