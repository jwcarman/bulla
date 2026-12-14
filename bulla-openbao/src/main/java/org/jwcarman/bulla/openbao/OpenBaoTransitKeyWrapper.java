/*
 * Copyright © 2026 James Carman
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.jwcarman.bulla.openbao;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.IOException;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyAlgs;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.openbao.client.OpenBaoClient;
import org.jwcarman.bulla.openbao.client.OpenBaoException;
import org.jwcarman.bulla.openbao.client.Transit;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.Kwk;
import org.jwcarman.bulla.spi.NewKwk;
import org.jwcarman.bulla.spi.RecoveredKwk;
import org.jwcarman.bulla.spi.SuiteHash;

/**
 * The {@code OPENBAO-AES-256-GCM-SHA256}, {@code OPENBAO-AES-256-GCM-SHA384} and {@code
 * OPENBAO-CHACHA20-POLY1305-SHA256} key wrappers: each slot's key-wrapping key is a 256-bit data
 * key from an OpenBao Transit key, which Transit encrypts with the cipher the id names. The AES ids
 * need an {@code aes256-gcm96} key and the ChaCha20 id a {@code chacha20-poly1305} key, neither
 * derived nor convergent; the two AES ids differ only in the slot hash. Use {@link
 * Aes256GcmSha256}, {@link Aes256GcmSha384} or {@link ChaCha20Poly1305Sha256}.
 *
 * <p><b>The server</b> is an {@link OpenBaoClient}, which holds the address, namespace and auth for
 * every key: pass one to the constructor, or use the no-argument constructor (the one {@code
 * ServiceLoader} uses), which shares one client made from the environment ({@code BAO_ADDR}, {@code
 * BAO_TOKEN} and so on, as {@link OpenBaoClient} describes) with every other OpenBao wrapper and
 * {@link OpenBaoKeyHolder} in the process, made on first use.
 *
 * <p><b>Configuration</b> (key settings): {@code key}, the Transit key's path {@code
 * <mount>/keys/<name>}, such as {@code transit/keys/orders}. Any other setting is refused. {@code
 * kid} is explicit and permanent; {@code key} may change without touching stored data.
 *
 * <p><b>Startup.</b> {@link #validate(KeyRef)} checks the settings, then reads the Transit key's
 * metadata, {@code GET {address}/v1/{mount}/keys/{name}} (the token's policy needs {@code read} on
 * {@code <mount>/keys/<name>}), and refuses with {@link BullaConfigurationException} a key of
 * another type, a {@code derived} key, a {@code convergent_encryption} key, a read or login that
 * OpenBao refuses (any 4xx), or no token at all. An OpenBao that is unreachable, sealed or
 * throttled does not stop startup: the check runs again before the key's first seal or open, and
 * refuses there with {@link KeyUnusableException}.
 *
 * <p><b>Calls.</b> Sealing calls {@code POST {address}/v1/{mount}/datakey/plaintext/{name}} with
 * {@code {"bits": 256, "associated_data": base64(bindHash)}}. The plaintext must be exactly 32
 * bytes and is the KWK; the ciphertext ({@code vault:v<N>:<base64>}, 1 to 6144 bytes) is the slot's
 * only field, {@code ciphertext}, stored as UTF-8 exactly as returned. Otherwise {@link
 * KeyUnusableException}. Opening calls {@code POST {address}/v1/{mount}/decrypt/{name}} with {@code
 * {"ciphertext": ..., "associated_data": base64(bindHash)}}; the plaintext must be exactly 32
 * bytes, else the generic {@link EnvelopeOpenException}. The key version reported on seal and open
 * is {@code N}, from the ciphertext prefix. Errors map per {@link OpenBaoErrors}. Tokens, secret
 * ids, JWTs and key bytes never appear in exception messages, {@code toString} or logs (this module
 * logs nothing).
 *
 * <p><b>Verified (2026-12-13)</b> against the OpenBao docs (openbao.org/docs/api/secret/transit,
 * /docs/api/auth/approle, /docs/api/auth/kubernetes, /docs/api, /docs/concepts/namespaces, via
 * Context7) and against an OpenBao 2.7.3 dev server ({@code openbao/openbao} container):
 *
 * <ul>
 *   <li>{@code datakey} and {@code decrypt} both accept {@code associated_data}, base64, "to also
 *       be authenticated with AEAD ciphers ({@code aes128-gcm96}, {@code aes256-gcm}, {@code
 *       chacha20-poly1305}, and {@code xchacha20-poly1305})". On 2.7.3, a data key made with
 *       associated data decrypts only with the same associated data, for both {@code aes256-gcm96}
 *       and {@code chacha20-poly1305} (other or missing: 400 "message authentication failed"). So
 *       Bulla always sends {@code bindHash}.
 *   <li>Ciphertext prefix: OpenBao still writes {@code vault:v<N>:} ("the first prefix ({@code
 *       vault}) identifies that it has been wrapped by OpenBao", Transit docs).
 *   <li>Errors (2.7.3): a missing Transit key is 400 "encryption key not found" on both calls (not
 *       404); a missing mount 404 "no handler for route"; a wrong or missing token 403 "permission
 *       denied"; a bad ciphertext 400 "invalid ciphertext: ..."; a signing key 400 "... not
 *       supported for key type ed25519"; a derived key without context 400 "missing 'context' for
 *       key derivation"; a sealed server 503 "Vault is sealed"; an unknown namespace 404. The body
 *       is always {@code {"errors": [...]}}; 429 is documented for standby health checks.
 * </ul>
 *
 * <p>Instances are thread-safe.
 */
public abstract sealed class OpenBaoTransitKeyWrapper implements KeyWrapper {

  /** The longest Transit ciphertext a slot may hold, in bytes (spec section 7.3). */
  static final int MAX_CIPHERTEXT_BYTES = 6144;

  private static final String CIPHERTEXT = "ciphertext";
  private static final String KEY = "key";
  private static final String AES_256_GCM = "aes256-gcm96";
  private static final Pattern TYPE = Pattern.compile("[a-z0-9-]{1,32}");

  private final String alg;
  private final SuiteHash hash;
  private final String keyType;
  final SharedClient client;
  private final Map<KeyRef, TransitKeyPath> paths = new ConcurrentHashMap<>();
  private final Set<KeyRef> checked = ConcurrentHashMap.newKeySet();

  private OpenBaoTransitKeyWrapper(
      String alg, SuiteHash hash, String keyType, SharedClient client) {
    this.alg = alg;
    this.hash = hash;
    this.keyType = keyType;
    this.client = client;
  }

  /** The {@code OPENBAO-AES-256-GCM-SHA256} key wrapper, over an {@code aes256-gcm96} key. */
  public static final class Aes256GcmSha256 extends OpenBaoTransitKeyWrapper {

    /**
     * Creates a wrapper over the process's shared client from the environment, made on first use.
     * This is the constructor {@code ServiceLoader} uses.
     */
    public Aes256GcmSha256() {
      this(SharedClient.ENVIRONMENT);
    }

    /**
     * Creates a wrapper over a client. Register it with the builder's {@code keyWrapper(...)}.
     *
     * @param client the OpenBao server's client
     */
    public Aes256GcmSha256(OpenBaoClient client) {
      this(SharedClient.of(client));
    }

    Aes256GcmSha256(SharedClient client) {
      super(KeyAlgs.OPENBAO_AES_256_GCM_SHA256, SuiteHash.SHA_256, AES_256_GCM, client);
    }
  }

  /**
   * The {@code OPENBAO-AES-256-GCM-SHA384} key wrapper, over an {@code aes256-gcm96} key, for CNSA
   * 2.0.
   */
  public static final class Aes256GcmSha384 extends OpenBaoTransitKeyWrapper {

    /**
     * Creates a wrapper over the process's shared client from the environment, as {@link
     * Aes256GcmSha256#Aes256GcmSha256()} does.
     */
    public Aes256GcmSha384() {
      this(SharedClient.ENVIRONMENT);
    }

    /**
     * Creates a wrapper over a client.
     *
     * @param client the OpenBao server's client
     */
    public Aes256GcmSha384(OpenBaoClient client) {
      this(SharedClient.of(client));
    }

    Aes256GcmSha384(SharedClient client) {
      super(KeyAlgs.OPENBAO_AES_256_GCM_SHA384, SuiteHash.SHA_384, AES_256_GCM, client);
    }
  }

  /**
   * The {@code OPENBAO-CHACHA20-POLY1305-SHA256} key wrapper, over a {@code chacha20-poly1305} key.
   */
  public static final class ChaCha20Poly1305Sha256 extends OpenBaoTransitKeyWrapper {

    /**
     * Creates a wrapper over the process's shared client from the environment, as {@link
     * Aes256GcmSha256#Aes256GcmSha256()} does.
     */
    public ChaCha20Poly1305Sha256() {
      this(SharedClient.ENVIRONMENT);
    }

    /**
     * Creates a wrapper over a client.
     *
     * @param client the OpenBao server's client
     */
    public ChaCha20Poly1305Sha256(OpenBaoClient client) {
      this(SharedClient.of(client));
    }

    ChaCha20Poly1305Sha256(SharedClient client) {
      super(
          KeyAlgs.OPENBAO_CHACHA20_POLY1305_SHA256, SuiteHash.SHA_256, "chacha20-poly1305", client);
    }
  }

  @Override
  public String alg() {
    return alg;
  }

  @Override
  public SuiteHash hash() {
    return hash;
  }

  @Override
  public NewKwk newKwk(KeyRef key, BindHash bind) {
    var path = checkedPath(key);
    Transit.DataKey dataKey;
    try {
      dataKey = transit(path).generateDataKey(path.name(), Kwk.LENGTH * 8, bind.bytes());
    } catch (OpenBaoException e) {
      throw OpenBaoErrors.onDataKey(key.name(), e);
    }
    var plaintext = dataKey.plaintext();
    try {
      if (plaintext.length != Kwk.LENGTH || dataKey.ciphertext().length() > MAX_CIPHERTEXT_BYTES) {
        throw new KeyUnusableException(
            key.name(), new IOException("OpenBao returned a data key Bulla cannot use"));
      }
      return new NewKwk(
          Kwk.of(plaintext),
          Fields.of(Map.of(CIPHERTEXT, dataKey.ciphertext().getBytes(UTF_8))),
          Optional.of(String.valueOf(dataKey.keyVersion())));
    } finally {
      Arrays.fill(plaintext, (byte) 0);
    }
  }

  @Override
  public RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind) {
    validateFields(fields);
    var ciphertext = new String(fields.require(CIPHERTEXT), UTF_8);
    var path = checkedPath(key);
    byte[] plaintext;
    try {
      plaintext = transit(path).decrypt(path.name(), ciphertext, bind.bytes());
    } catch (OpenBaoException e) {
      throw OpenBaoErrors.onDecrypt(key.name(), e);
    }
    try {
      if (plaintext.length != Kwk.LENGTH) {
        throw new EnvelopeOpenException();
      }
      return new RecoveredKwk(
          Kwk.of(plaintext),
          Optional.of(String.valueOf(Transit.ciphertextVersion(ciphertext).orElseThrow())));
    } finally {
      Arrays.fill(plaintext, (byte) 0);
    }
  }

  @Override
  public void validate(KeyRef key) {
    var path = paths.computeIfAbsent(key, OpenBaoTransitKeyWrapper::parse);
    try {
      check(key, path);
    } catch (KeyServiceUnavailableException _) {
      // Unreachable, sealed or throttled: start anyway; the key's first call checks it.
    } catch (KeyUnusableException e) {
      throw new BullaConfigurationException(e.getCause().getMessage(), e);
    }
  }

  /**
   * The {@code kid}, then the address (scheme, host and port), Transit mount, Transit key name,
   * namespace if any and auth method of a validated key. Never a token, role id, secret id, role
   * name or credential file path.
   */
  @Override
  public String describe(KeyRef key) {
    var kid = "kid " + key.kid();
    var path = paths.get(key);
    if (path == null) {
      return kid;
    }
    var server = client.get();
    return kid
        + ", address "
        + server.address()
        + ", mount "
        + path.mount()
        + ", key "
        + path.name()
        + (server.namespace().isEmpty() ? "" : ", namespace " + server.namespace())
        + ", auth "
        + server.authMethod();
  }

  @Override
  public void validateFields(Fields fields) {
    if (!Set.of(CIPHERTEXT).equals(fields.names())) {
      throw new EnvelopeOpenException();
    }
    var bytes = fields.require(CIPHERTEXT);
    if (bytes.length > MAX_CIPHERTEXT_BYTES
        || Transit.ciphertextVersion(new String(bytes, UTF_8)).isEmpty()) {
      throw new EnvelopeOpenException();
    }
  }

  /** Reads a key's settings: {@code key} only. */
  private static TransitKeyPath parse(KeyRef key) {
    for (var setting : key.settings().names()) {
      if (!KEY.equals(setting)) {
        throw new BullaConfigurationException(
            "unknown setting for key " + key.name() + ": " + setting);
      }
    }
    return TransitKeyPath.setting(key.settings().require(KEY));
  }

  private Transit transit(TransitKeyPath path) {
    return client.get().transit(path.mount());
  }

  /**
   * The key's parsed path, cached per configured key, once its Transit key has passed {@link
   * #check}. Settings that never passed {@link #validate}, or a client that cannot be made, make
   * the call fail with {@link KeyUnusableException}, before any request.
   */
  private TransitKeyPath checkedPath(KeyRef key) {
    TransitKeyPath path;
    try {
      path = paths.computeIfAbsent(key, OpenBaoTransitKeyWrapper::parse);
      if (!checked.contains(key)) {
        check(key, path);
      }
    } catch (BullaConfigurationException e) {
      throw new KeyUnusableException(key.name(), e);
    }
    return path;
  }

  /**
   * Reads the Transit key's metadata and refuses a key of another type, a derived key or a
   * convergent key.
   *
   * @throws KeyUnusableException if OpenBao refuses the read, or the key is unsuitable; the cause's
   *     message says which
   * @throws KeyServiceUnavailableException if OpenBao is unreachable, sealed or throttled
   * @throws BullaConfigurationException if the shared client cannot be made
   */
  private void check(KeyRef key, TransitKeyPath path) {
    Transit.KeyInfo info;
    try {
      info = transit(path).readKey(path.name());
    } catch (OpenBaoException e) {
      throw OpenBaoErrors.onKeyRead(key.name(), e);
    }
    var type = TYPE.matcher(info.type()).matches() ? info.type() : "of no known type";
    String problem = null;
    if (!keyType.equals(type)) {
      problem = "the Transit key is " + type + ", but " + alg + " needs " + keyType;
    } else if (info.derived()) {
      problem = "the Transit key is derived; " + alg + " needs a key that is not";
    } else if (info.convergentEncryption()) {
      problem = "the Transit key is convergent; " + alg + " needs a key that is not";
    }
    if (problem != null) {
      throw new KeyUnusableException(key.name(), new IOException(problem));
    }
    checked.add(key);
  }

  @Override
  public String toString() {
    return "OpenBaoTransitKeyWrapper[" + paths.size() + " keys]";
  }
}
