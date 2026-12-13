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

import java.time.Clock;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.NewKwk;
import org.jwcarman.bulla.spi.RecoveredKwk;
import org.jwcarman.bulla.spi.SuiteHash;

/**
 * The {@code OPENBAO-TRANSIT-SHA256} key wrapper: each slot's key-wrapping key is a 256-bit data
 * key from an OpenBao Transit key ({@code aes256-gcm96} or {@code chacha20-poly1305}, not derived
 * or convergent).
 *
 * <p><b>Configuration</b> (key settings): {@code address} ({@code https://host[:port]}; plain
 * {@code http} only to {@code localhost} or a loopback IP literal; no path, query or credentials),
 * {@code mount} (default {@code transit}), {@code key} (the Transit key name), optional {@code
 * namespace} (sent as {@code X-Vault-Namespace}), and {@code auth}: {@code token} (with {@code
 * token} or {@code token-file}), {@code approle} ({@code role-id}, and {@code secret-id} or {@code
 * secret-id-file}, optional {@code auth-mount}, default {@code approle}) or {@code kubernetes}
 * ({@code role}, optional {@code service-account-token-file}, default {@code
 * /var/run/secrets/kubernetes.io/serviceaccount/token}, optional {@code auth-mount}, default {@code
 * kubernetes}). Any other setting is refused. {@link #validate(KeyRef)} checks all of it without
 * calling OpenBao. {@code kid} is explicit and permanent; {@code address}, {@code mount} and {@code
 * key} may change without touching stored data.
 *
 * <p><b>Calls.</b> Sealing calls {@code POST {address}/v1/{mount}/datakey/plaintext/{key}} with
 * {@code {"bits": 256, "associated_data": base64(bindHash)}}. The plaintext (base64) must decode,
 * canonically, to exactly 32 bytes and is the KWK; the ciphertext ({@code vault:v<N>:<base64>}, 1
 * to 6144 bytes) is the slot's only field, {@code ciphertext}, stored as UTF-8 exactly as returned;
 * a {@code key_version} in the response must equal {@code N}. Otherwise {@link
 * KeyUnusableException}. Opening calls {@code POST {address}/v1/{mount}/decrypt/{key}} with {@code
 * {"ciphertext": ..., "associated_data": base64(bindHash)}}; the plaintext must decode to exactly
 * 32 bytes, else the generic {@link EnvelopeOpenException}. The key version reported on seal and
 * open is {@code N}, from the ciphertext prefix. {@link RecoveredKwk#kid()} is the configured
 * {@code kid} (core ignores it). Errors map per {@link OpenBaoErrors}; a 403 also drops a cached
 * login token at least 30 seconds old so the next call logs in again. Tokens, secret ids, JWTs and
 * key bytes never appear in exception messages, {@code toString} or logs (this module logs
 * nothing).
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
 *   <li>{@code datakey/plaintext} response: {@code {"data": {"plaintext": <base64>, "ciphertext":
 *       "vault:v1:...", "key_version": 1}}} ({@code key_version} is in the 2.7.3 response, not in
 *       the documented sample, so it is optional). {@code bits} accepts 128, 256 or 512; Bulla
 *       sends 256. {@code decrypt} response: {@code {"data": {"plaintext": <base64>}}}.
 *   <li>Ciphertext prefix: OpenBao still writes {@code vault:v<N>:} ("the first prefix ({@code
 *       vault}) identifies that it has been wrapped by OpenBao", Transit docs).
 *   <li>Errors (2.7.3): a missing Transit key is 400 "encryption key not found" on both calls (not
 *       404); a missing mount 404 "no handler for route"; a wrong or missing token 403 "permission
 *       denied"; a bad ciphertext 400 "invalid ciphertext: ..."; a signing key 400 "... not
 *       supported for key type ed25519"; a derived key without context 400 "missing 'context' for
 *       key derivation"; a sealed server 503 "Vault is sealed"; an unknown namespace 404. The body
 *       is always {@code {"errors": [...]}}; 429 is documented for standby health checks.
 *   <li>Namespaces exist in OpenBao and use the {@code X-Vault-Namespace} header (concepts and API
 *       docs). The token header is {@code X-Vault-Token}.
 * </ul>
 *
 * <p><b>HTTP</b> goes through {@link HttpTransport}, by default the JDK {@code HttpClient} with a
 * 10-second connect timeout, a 30-second deadline per request covering the whole response body (the
 * client is built on first use), redirects off and the JDK's default TLS.
 *
 * <p>Instances are thread-safe.
 */
public final class OpenBaoTransitKeyWrapper implements KeyWrapper {

  private static final String ALG = "OPENBAO-TRANSIT-SHA256";
  private static final String CIPHERTEXT = "ciphertext";

  private final TransitClient client;
  private final Map<KeyRef, Connection> connections = new ConcurrentHashMap<>();

  /**
   * Creates a wrapper over {@link HttpTransport#jdk()} and the system clock. This is the
   * constructor {@code ServiceLoader} uses.
   */
  public OpenBaoTransitKeyWrapper() {
    this(HttpTransport.jdk(), Clock.systemUTC());
  }

  /**
   * Creates a wrapper over a caller-supplied transport, for example {@code
   * HttpTransport.of(HttpClient)} with a client that trusts a private CA. Register it with the
   * builder's {@code keyWrapper(...)}.
   *
   * @param transport sends the HTTP requests
   * @param clock decides when cached login tokens are renewed
   */
  public OpenBaoTransitKeyWrapper(HttpTransport transport, Clock clock) {
    this.client =
        new TransitClient(
            Objects.requireNonNull(transport, "transport"), Objects.requireNonNull(clock, "clock"));
  }

  @Override
  public String alg() {
    return ALG;
  }

  @Override
  public SuiteHash hash() {
    return SuiteHash.SHA_256;
  }

  @Override
  public NewKwk newKwk(KeyRef key, BindHash bind) {
    var dataKey = client.dataKey(key.name(), connection(key), bind);
    return new NewKwk(
        dataKey.kwk(),
        Fields.of(Map.of(CIPHERTEXT, dataKey.ciphertext().getBytes(UTF_8))),
        Optional.of(dataKey.version()));
  }

  @Override
  public RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind) {
    validateFields(fields);
    var ciphertext = new String(fields.require(CIPHERTEXT), UTF_8);
    var kwk = client.decrypt(key.name(), connection(key), ciphertext, bind);
    return new RecoveredKwk(kwk, Optional.of(TransitClient.version(ciphertext)));
  }

  @Override
  public void validate(KeyRef key) {
    connections.computeIfAbsent(key, Connection::parse);
  }

  /**
   * The {@code kid}, then the address (scheme, host and port), Transit mount, Transit key name,
   * namespace if any and auth method of a validated key. Never a token, role id, secret id, role
   * name or credential file path.
   */
  @Override
  public String describe(KeyRef key) {
    var kid = "kid " + key.kid();
    var connection = connections.get(key);
    return connection == null ? kid : kid + ", " + connection.describe();
  }

  @Override
  public void validateFields(Fields fields) {
    if (!Set.of(CIPHERTEXT).equals(fields.names())) {
      throw new EnvelopeOpenException();
    }
    var bytes = fields.require(CIPHERTEXT);
    if (bytes.length > TransitClient.MAX_CIPHERTEXT_BYTES
        || !TransitClient.validCiphertext(new String(bytes, UTF_8))) {
      throw new EnvelopeOpenException();
    }
  }

  /**
   * The key's parsed settings, cached per configured key. Settings that never passed {@link
   * #validate} make the call fail with {@link KeyUnusableException}, before any request.
   */
  private Connection connection(KeyRef key) {
    try {
      return connections.computeIfAbsent(key, Connection::parse);
    } catch (BullaConfigurationException e) {
      throw new KeyUnusableException(key.name(), e);
    }
  }

  @Override
  public String toString() {
    return "OpenBaoTransitKeyWrapper[" + connections.size() + " keys]";
  }
}
