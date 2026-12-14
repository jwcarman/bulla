# PKCS#11 (HSMs)

`alg: PKCS11-SP800-108-HMAC-SHA256` or `PKCS11-SP800-108-HMAC-SHA384` · module: `bulla-pkcs11`

Derives slot keys with an HMAC key held in a hardware security module (HSM), reached
through PKCS#11. The key never leaves the HSM.

```xml
<dependency>
  <groupId>org.jwcarman.bulla</groupId>
  <artifactId>bulla-pkcs11</artifactId>
</dependency>
```

The module depends only on `bulla-core`. PKCS#11 support comes from the JDK's own `SunPKCS11`
provider (module `jdk.crypto.cryptoki`). The wrapper is found through `ServiceLoader` and is
loaded only when a configured key names one of its ids. The module holds no ML-KEM or signing
keys: there is no `private-key-ref` for PKCS#11.

## How it works

For each slot the HSM computes a key-derivation output, and that output is the slot's
key-wrapping key. Core then wraps the data key under it locally with its fixed AES-256-GCM
slot wrap, as it does for every backend. This is **key diversification**, the scheme KMS
services and payment HSMs use: one master key inside the device, and a distinct key per item
derived from it.

The derivation is the NIST SP 800-108 KDF in counter mode, with HMAC-SHA256 as the PRF and a
single block (L = 256). It is one `CKM_SHA256_HMAC` operation on the HSM over exactly:

```
[1]_32 || Label || 0x00 || Context || [256]_32

Label   = "bulla/key1/pkcs11-sp800-108"           (ASCII)
Context = str8("PKCS11-SP800-108-HMAC-SHA256") || salt || bindHash
```

`PKCS11-SP800-108-HMAC-SHA384` is the same KDF with HMAC-SHA384 as the PRF: one
`CKM_SHA384_HMAC` operation over the same input, still L = 256 and `[256]_32`, with its own id
in the Context, of which the leftmost 256 bits are the key-wrapping key. Its suite hash is
SHA-384, for the [CNSA 2.0 profile](../cnsa.md#kms-keys).

`[i]_32` is a 32-bit big-endian integer. `str8` is a one-byte length followed by the ASCII
id. Each slot stores one field, `salt`: 32 random bytes chosen when the slot is written. The
envelope's [binding hash](index.md#the-binding-hash) is an input to the HSM operation, so a slot
moved to another envelope derives a different key and the envelope doesn't open.

### Why not wrap on the HSM

Other backends have the KMS wrap a key. Here the HSM derives it instead, because:

- **It is portable.** `CKM_SHA256_HMAC` is close to universal. AES key wrap and AES-GCM are
  not reliably usable through the JDK's `SunPKCS11` provider. With SoftHSM 2.7, `SunPKCS11`
  doesn't expose AES key wrap at all, and its AES-GCM calls fail.
- **There is no nonce limit.** HMAC needs no IV, so there is no GCM 2^32 limit per key and no
  IV to manage.
- **FIPS-mode HSMs often restrict unwrap.** Many refuse to release an unwrapped key's bytes.
  An HMAC output is ordinary data.
- **Backups just work.** The derivation is deterministic, so a backup or standby HSM holding a
  clone of the same key opens the same envelopes.

The trust model is the same as for a KMS: whoever may use the HSM key can recover any slot's
key-wrapping key.

## Configuring keys

```yaml
bulla:
  seal:
    keys: [ hsm ]
  keys:
    hsm:
      alg: PKCS11-SP800-108-HMAC-SHA256
      kid: hsm-2026
      library: /usr/lib/softhsm/libsofthsm2.so   # your HSM vendor's PKCS#11 library
      slot: 1394899945
      key-label: bulla-kek
      pin: ${BULLA_PKCS11_PIN}                   # from a secret, never from application.yml
```

`kid`
:   Explicit and permanent, like every key. The other settings may change, for example when
    the key moves to a new HSM that holds a clone of it, without touching stored data.

`library`
:   The PKCS#11 library file from your HSM vendor. A path containing `$`, `"`, `#` or a
    control character is refused, because `SunPKCS11`'s configuration syntax would read those
    as more than a path.

`slot`
:   The PKCS#11 slot id of the token, as a decimal number. `SunPKCS11` can't select a token by
    its label. SoftHSM prints the id when it initialises a token ("reassigned to slot …"), and
    `softhsm2-util --show-slots` lists them. Your vendor's tools show theirs.

`key-label`
:   The key's `CKA_LABEL`.

`pin`
:   The token's user PIN. Load it like any other secret (see
    [Where secrets live](../secrets.md)): an environment variable, a mounted secret through
    Spring's configtree, or a secret store. It is never logged, and it never appears in an
    exception message, a `toString` or the [startup summary](../operations.md#startup-summary).
    The summary shows the `kid`, slot and key label only.

Any other setting is refused. Startup loads the library and logs in. It finds the key, checks
that the token offers `CKM_SHA256_HMAC` (`CKM_SHA384_HMAC` for the SHA-384 id) and runs one probe HMAC with the key. Any problem
refuses the configuration with a message naming the step: the library or slot, the login (a
wrong PIN), a missing key label, or a key the token won't HMAC with.

## Create the key

The key is a 256-bit generic secret key (`CKK_GENERIC_SECRET`), the type `SunPKCS11` creates
for HMAC keys. For `PKCS11-SP800-108-HMAC-SHA384`, make it 384 bits, generated as `HmacSHA384`
in the program below: SoftHSM refuses a `CKM_SHA384_HMAC` key shorter than 48 bytes. It needs these attributes:

| Attribute | Value |
|---|---|
| `CKA_CLASS` | `CKO_SECRET_KEY` |
| `CKA_KEY_TYPE` | `CKK_GENERIC_SECRET` |
| `CKA_VALUE_LEN` | 32 |
| `CKA_TOKEN` | true |
| `CKA_SENSITIVE` | true |
| `CKA_EXTRACTABLE` | false |
| `CKA_SIGN` | true |
| `CKA_LABEL` | the `key-label` |

Generate it **inside** the HSM, with your vendor's tools or the program below. Don't import key
bytes made elsewhere.

**SoftHSM, as a worked example.** Install SoftHSM2 (`apt-get install softhsm2`,
`brew install softhsm`) and create a token:

```bash
softhsm2-util --init-token --free --label bulla --so-pin <so-pin> --pin <user-pin>
# The token has been initialized and is reassigned to slot 1394899945
```

Then generate the key on the token through `SunPKCS11`. Save the program below as
`CreateBullaKey.java` and run `java CreateBullaKey.java <library> <slot> <key-label>`. It asks
for the user PIN.

```java
import java.security.KeyStore;
import java.security.Security;
import javax.crypto.KeyGenerator;

/** Usage: java CreateBullaKey.java <library> <slot> <key-label>; asks for the user PIN. */
public class CreateBullaKey {
  public static void main(String[] args) throws Exception {
    var provider = Security.getProvider("SunPKCS11").configure("""
        --name = create
        library = %s
        slot = %s
        attributes(generate, CKO_SECRET_KEY, *) = {
          CKA_SENSITIVE = true
          CKA_EXTRACTABLE = false
        }
        """.formatted(args[0], args[1]));
    var store = KeyStore.getInstance("PKCS11", provider);
    store.load(null, System.console().readPassword("User PIN: "));
    var generator = KeyGenerator.getInstance("HmacSHA256", provider);
    generator.init(256);
    store.setEntry(args[2], new KeyStore.SecretKeyEntry(generator.generateKey()), null);
    System.out.println("Created " + store.getKey(args[2], null));
  }
}
```

It prints `... Generic Secret secret key, ... token object, sensitive, unextractable)`.
`keytool -genseckey` is not a substitute: with a PKCS#11 keystore it generates the key in
software and then imports it.

To check that an HSM supports the mechanism, run `SunPKCS11` with `showInfo = true` in its
configuration. The mechanism list must include `CKM_SHA256_HMAC` (or `CKM_SHA384_HMAC`) with
`CKF_SIGN`. Your
vendor's tools list the mechanisms too.

## No global provider

Each configured key gets its own `SunPKCS11` instance from
`Security.getProvider("SunPKCS11").configure(...)`, and that instance is passed explicitly to
every `KeyStore` and `Mac` call. It is **never registered** with `Security.addProvider`, so no
other code in the JVM can reach the HSM through it, and `Security.getProviders()` is unchanged.
The tests check this.

## Concurrency, sessions and errors

`SunPKCS11` pools the token's sessions, and each operation uses its own `Mac`, so concurrent
seals and opens are safe.

| What happens | Bulla exception |
|---|---|
| The HSM fails or refuses a call (device error, lost session, logout, token reset), or the key can't be found again afterwards | `KeyServiceUnavailableException` (retryable) |
| A wrong key, or an edited slot or envelope | `EnvelopeOpenException` (generic): the derived key is simply different |
| A malformed slot (not exactly one 32-byte `salt`) | `EnvelopeOpenException` |
| Bad settings, a wrong PIN, a missing key label or a key that can't HMAC, at startup | `BullaConfigurationException` |

After a failed call, the key's own provider instance logs in and looks the key up again on
its next use. No new provider is ever made. So a token that was reset or logged out
recovers without a restart, and nothing accumulates however often it happens.

- **A failed attempt is remembered.** Calls then fail at once, without touching the HSM,
  and there is at most one more attempt every 30 seconds.
- **A PIN the HSM refuses is never retried** (`CKR_PIN_INCORRECT`, `CKR_PIN_LOCKED`). Many
  HSMs lock the PIN, or erase the partition, after a few failed logins. Instead the key keeps
  failing with `KeyServiceUnavailableException` ("the token refused the pin; fix it and
  restart") until the application restarts with the right PIN.

- **No time bound.** Bulla sets no deadline on a PKCS#11 call, unlike the network key
  services: a call to an HSM that stops answering lasts as long as the vendor's PKCS#11
  library lets it, and an open waiting on it doesn't fall through to the next slot until
  it returns. A re-login holds the key's lock, so other calls on that key wait too. Set the
  vendor library's own timeouts.

!!! note "Login state belongs to the process"
    PKCS#11 login is per process per token, not per session or provider. While one
    configured key is logged in to a token, `SunPKCS11` doesn't log in again for another key
    on the same token, so that key's PIN isn't checked. Give all keys on one token the same
    PIN.

## Vendor differences

Slot ids are fixed on some HSMs and assigned when a token is initialised on others (SoftHSM).
Vendor tools differ in the default key attributes, so set `CKA_SIGN`, `CKA_SENSITIVE` and
`CKA_EXTRACTABLE` explicitly. Keys of type `CKK_SHA256_HMAC`, which some tools create, are
untested: `SunPKCS11`'s key store may not list them. Use a generic secret.

## Testing

The module's tests run against a real PKCS#11 token: a throwaway SoftHSM2 token created per
test run in a temporary directory, through a `SOFTHSM2_CONF` that the build points into
`target/`. Your own SoftHSM tokens are never touched. The library is taken from
`BULLA_PKCS11_LIBRARY`, else `/opt/homebrew/lib/softhsm/libsofthsm2.so`,
`/usr/lib/softhsm/libsofthsm2.so` or `/usr/local/lib/softhsm/libsofthsm2.so`. Without SoftHSM
the tests are skipped locally. In CI (`CI=true`) they fail instead. They were written against SoftHSM
2.7.0 (macOS), and CI runs them on Ubuntu's SoftHSM 2 package.
