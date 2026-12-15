# Azure Key Vault

`alg: AZURE-KV-AES-256-GCM-SHA256` or `AZURE-KV-AES-256-GCM-SHA384` · module: `bulla-azure-keyvault`

Wraps key-wrapping keys with an AES-256 key held in an HSM: an `oct-HSM` key in a **Premium**
Key Vault, or a key in a **Managed HSM**. The module depends on `bulla-core`, Microsoft's
`azure-security-keyvault-keys` and `azure-identity`, and the JDK's own HTTP client (see
[Client and TLS](#client-and-tls)). It has been tested against a Premium vault only, not a
Managed HSM.

```xml
<dependency>
  <groupId>org.jwcarman.bulla</groupId>
  <artifactId>bulla-azure-keyvault</artifactId>
</dependency>
```

Putting the jar on the classpath enables nothing by itself: the wrapper is discovered through
`ServiceLoader` and used only when a configured key names one of its ids. The `-SHA384`
id calls Key Vault the same way and differs only in the suite hash; it is for the
[CNSA 2.0 profile](../cnsa.md#kms-keys).

A **Standard** vault can't hold this key: Key Vault keeps AES keys only in HSMs, so a Standard
vault offers only RSA and EC keys. Azure has no post-quantum keys.

## Creating the key

```bash
# A Premium vault (or use a Managed HSM)
az keyvault create --name acme-kv --resource-group acme --sku premium \
  --enable-rbac-authorization true

# An AES-256 key, allowed to encrypt and decrypt
az keyvault key create --vault-name acme-kv --name kwk \
  --kty oct-HSM --size 256 --ops encrypt decrypt
```

On a Managed HSM, use `--hsm-name` in place of `--vault-name`.

## Configuring keys

```yaml
bulla:
  keys:
    orders:
      alg: AZURE-KV-AES-256-GCM-SHA256
      kid: https://acme-kv.vault.azure.net/keys/kwk
```

`kid`
:   The key's URL **without a version**: `https://<vault>.vault.azure.net/keys/<name>`, or
    `https://<hsm>.managedhsm.azure.net/keys/<name>` (the `azure.cn` and `usgovcloudapi.net`
    clouds too). It is stored in every slot the key writes. Sealing uses the key's current
    version and the slot records which, so [rotation](#rotation) needs no configuration change.

There are no other settings; any setting is refused at startup. Configure as many keys as you
need, beside keys of other kinds, as for any backend; `equivalents` aren't allowed.

## How it works

Sealing draws a fresh 32-byte key-wrapping key from the JDK's `SecureRandom` and calls the key's
`encrypt` operation:

```
POST <kid>//encrypt   { alg: A256GCM, value: KWK, aad: <binding hash> }
```

The HSM chooses a random 12-byte IV (Key Vault refuses a request that brings one) and answers
with the version it used, the IV, the 16-byte tag and the ciphertext. The version must be a
version of `kid`, or the seal fails with `KeyUnusableException`. The slot stores four fields:
`version` (32 hex characters), `iv` (12 bytes), `tag` (16) and `ciphertext` (32). Opening calls
`decrypt` on that version with the IV, tag, ciphertext and the binding hash as `aad`; the
plaintext must be exactly 32 bytes. Both report the version as the key version.

Why AES-GCM with the [binding hash](index.md#the-binding-hash) as AAD: an Azure AES key also
offers AES key wrap (`A256KW`), which takes no associated data. With GCM, Key Vault itself
refuses a slot moved to another envelope, as Cloud KMS and AWS KMS do, and nothing about your
own context reaches Key Vault or its logs. The id names the mechanism (`AES-256-GCM`) because one
Azure key allows several; see [how an id is named](index.md#how-an-id-is-named).

Every operation runs in the vault: the SDK's local cryptography, which would first read the key,
is turned off.

At **startup**, the wrapper checks only the URL and the settings; it never calls Key Vault, so a
service starts without reaching the vault, and an open-only one needs only `decrypt`. A missing,
disabled or expired key, one that isn't AES-256 or doesn't allow the operation, or a missing role
shows on first use as `KeyUnusableException`, with Key Vault's answer as the cause, for example:

```
Status code 403, "{"error":{"code":"Forbidden","message":"Operation encrypt is not allowed on a
disabled key.","innererror":{"code":"KeyDisabled"}}}"
```

## Permissions

With RBAC, grant on the key (or the vault) to the identity Bulla runs as:

| Role | Needed for |
|---|---|
| `Key Vault Crypto User` | sealing and opening |

```bash
az role assignment create --role "Key Vault Crypto User" \
  --assignee <principal id> \
  --scope "$(az keyvault show --name acme-kv --query id -o tsv)/keys/kwk"
```

Bulla calls only `encrypt` and `decrypt`; it never reads the key. On a Managed HSM, assign the
local role `Managed HSM Crypto User`. With vault access policies instead of RBAC, grant the key
permissions `encrypt` and `decrypt`.

## Rotation

Rotate the key in Azure (`az keyvault key rotate`, or a rotation policy). New slots use the new
current version; slots sealed earlier name their own version and keep opening while it is
enabled. Disabling an old version makes its slots fail with `KeyUnusableException`, so
[rewrap](../operations.md#rewrap) them first: a key version alone never makes a value stale, so
refresh with `RefreshOption.ALWAYS_REWRAP`, selecting the rows still on that version.

## Errors

| Key Vault answer | Bulla exception |
|---|---|
| 401, 408, 429 (throttling), any 5xx, a network failure, or a credential that can't get a token | `KeyServiceUnavailableException` |
| 403 (`KeyDisabled`, `KeyExpired`, `KeyOperationForbidden`, or a missing role) and 404 (`KeyNotFound`, for a key or a version) | `KeyUnusableException` |
| On seal, anything else (400 for a key that isn't AES-256) | `KeyUnusableException` |
| On open, anything else (400 `BadParameter`, "Unable to decrypt specified value with this key.", for another binding hash or a changed IV, tag or ciphertext) | `RefusedException` (generic) |

A key service that is unavailable on open falls through to the envelope's next usable slot. The
two distinguishable exceptions name the configured key and carry the SDK's exception as their
cause. Key Vault answers a disabled key with 403 on `decrypt` as on `encrypt`, before it looks at
the ciphertext, so a disabled key is never reported as tampering.

The reverse doesn't hold. The slot's `version` chooses which version `decrypt` calls, and
nothing can authenticate it first. So a slot whose `version` was edited to one that doesn't
exist (404) or is disabled (403) is also `KeyUnusableException`, because Key Vault gives the
same answer as for a deleted or disabled key. One altered record can therefore look like a
missing key; it reveals nothing and opens nothing.

## Client and TLS

Each call builds the SDK's `CryptographyClient` the standard way, from the credential and the
HTTP client; that is cheap and does no I/O. The SDK finds the tenant and the token's scope from
Key Vault's own authentication challenge, so a vault in another tenant needs no setting. It
retries throttling, server errors and network failures **once**, after about 0.8 seconds (or
as long as Key Vault's `Retry-After` asks), before Bulla reports
`KeyServiceUnavailableException`.

The default wrapper uses [`DefaultAzureCredential`](https://learn.microsoft.com/azure/developer/java/sdk/authentication/credential-chains)
(environment variables, workload or managed identity, `az login`, and so on) and the JDK's HTTP
client with a 10-second response timeout (10 seconds to connect), both created on first use and
kept for the life of the JVM. So a hung service fails a call within about 30 seconds (two
tries of 10 seconds, plus the wait); Bulla then tries the next slot. A throttled vault whose
`Retry-After` asks for a longer wait can take longer, as the SDK honours it. Each call asks the credential for a token: managed, workload
and environment credentials answer from their own cache, but walking the whole chain, or the
Azure CLI, can take seconds. In production, pass the one credential you use, such as a
`ManagedIdentityCredential`.

The module swaps Netty, which both Azure artifacts bring by default, for
`azure-core-http-jdk-httpclient`: Netty would add about 24 MiB in 38 jars. With it, the module's
dependencies are about 10 MiB in 17 jars, of which JNA (for `azure-identity`'s token cache) is
3 MiB. The JDK's TLS stack offers the hybrid post-quantum key exchange `X25519MLKEM768` first by
default on JDK 25.

For another credential, a proxy or other timeouts, build the wrapper yourself and register it:

```java
var wrapper = new AzureKeyVaultKeyWrapper.Sha256(credential, httpClient);   // or .Sha384
Bulla bulla = Bulla.builder().keyWrapper(wrapper).key(...).build();
```

With Spring Boot, define it as an `AzureKeyVaultKeyWrapper.Sha256` (or `.Sha384`) bean: it
replaces that default.

## Testing

The default test suite runs against an in-memory fake Key Vault: a local HTTP server, reached
through the real JDK HTTP client, that answers as the real service did (the responses, the 400
for an IV on `encrypt`, and the error codes above were recorded against a Premium vault).

The live tests are opt-in and use `DefaultAzureCredential`:

| Variable | |
|---|---|
| `BULLA_AZURE_KEY` | an AES-256 key's URL without a version; enables the live tests (`Key Vault Crypto User`) |
| `BULLA_AZURE_OLD_VERSION` | optional: a version of that key other than the current one, left by a rotation; without it the rotation test is skipped |
| `BULLA_AZURE_DISABLED_KEY` | optional: another such key whose current version is disabled; without it the disabled test is skipped |

```bash
BULLA_AZURE_KEY=https://acme-kv.vault.azure.net/keys/kwk \
BULLA_AZURE_OLD_VERSION=760971fbecc2472f8b730c00f59fba04 \
BULLA_AZURE_DISABLED_KEY=https://acme-kv.vault.azure.net/keys/kwk-disabled \
./mvnw -B -pl bulla-azure-keyvault -am test -Dtest=AzureKeyVaultLiveTest -Dsurefire.failIfNoSpecifiedTests=false
```

They check a seal/open round trip through `Bulla`; that a slot moved to another envelope is
refused generically; that a slot sealed by an older version still opens; and that a disabled key
is `KeyUnusableException` on seal and open.
