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

import java.time.Clock;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.spi.KeySettings;
import org.jwcarman.bulla.spi.PrivateKeyHolder;
import org.jwcarman.bulla.spi.SignatureScheme;

/**
 * Holds ML-DSA signing keys in OpenBao Transit, for core's own {@code ML-DSA-44}, {@code ML-DSA-65}
 * and {@code ML-DSA-87} signers: the signatures are exactly the schemes' own, so verifiers use the
 * public key locally and need no OpenBao access. OpenBao has no ML-KEM, so it holds no KEM keys.
 *
 * <p><b>Registration.</b> OpenBao has no ambient credentials, so this holder is never discovered
 * with {@code ServiceLoader}: create it with the server's settings and register it with the
 * builder's {@code privateKeyHolder(...)} (in Spring Boot, define it as a bean). The settings are a
 * Transit key's settings without {@code mount} and {@code key}: {@code address}, optional {@code
 * namespace}, and {@code auth} with its own settings, as {@link OpenBaoTransitKeyWrapper} documents
 * them. One holder serves one server; register one per server.
 *
 * <p><b>Reference.</b> A {@code private-key-ref} it {@link #holds} is {@code
 * openbao:<address>/<mount>/keys/<key>/versions/<n>}, where {@code <address>} is this holder's
 * {@code address} exactly as configured (scheme, host and port; no trailing slash), for example
 * {@code openbao:https://bao.example.com:8200/transit/keys/signing/versions/1}. The version is
 * required: Transit signs with the version named, so rotating the key never changes the configured
 * public key's signer.
 *
 * <p><b>Calls.</b> {@link #signer} reads the Transit key's metadata ({@code read} on {@code
 * <mount>/keys/<key>}) and refuses a key whose {@code type} is not the alg's {@code mldsa-44},
 * {@code mldsa-65} or {@code mldsa-87}. Signing calls {@code POST {address}/v1/{mount}/sign/{key}}
 * ({@code update} on {@code <mount>/sign/<key>}) with {@code {"input": base64(message),
 * "key_version": n}}. Errors map as for a data key ({@link OpenBaoErrors}). Requests retry and time
 * out as the key wrappers' do.
 *
 * <p><b>Verified (2026-12-14)</b> against the OpenBao Transit docs (via Context7) and an OpenBao
 * 2.7.3 dev server: {@code mldsa-*} keys sign pure ML-DSA, and Transit ignores {@code
 * hash_algorithm} and {@code context} for them, so the signature is FIPS 204 ML-DSA.Sign with the
 * empty context, which the JDK verifies; the key read's {@code keys.<n>.public_key} is the raw FIPS
 * 204 public key in base64. The response is {@code {"data": {"signature": "vault:v<n>:<base64>",
 * "key_version": n}}}; a {@code key_version} newer than the latest is a 400.
 *
 * <p>Thread-safe. Credentials never appear in exceptions or {@code toString}.
 */
public final class OpenBaoKeyHolder implements PrivateKeyHolder {

  private static final String NAME = "OpenBao key holder";
  private static final Map<String, String> KEY_TYPES =
      Map.of("ML-DSA-44", "mldsa-44", "ML-DSA-65", "mldsa-65", "ML-DSA-87", "mldsa-87");
  private static final Pattern TYPE = Pattern.compile("[a-z0-9-]{1,32}");

  /** After the prefix: the mount, then {@code /keys/<key>/versions/<n>}. */
  private static final Pattern REF =
      Pattern.compile(
          "(?<mount>.+)/keys/(?<key>[^/]+)/versions/(?<version>[1-9]\\d{0,8})", Pattern.DOTALL);

  private final Connection server;
  private final String prefix;
  private final TransitClient client;

  /**
   * Creates a holder over {@link HttpTransport#jdk()} and the system clock.
   *
   * @param settings the server's settings: {@code address}, optional {@code namespace}, {@code
   *     auth} and its settings
   * @throws BullaConfigurationException naming the first bad setting, never its value
   */
  public OpenBaoKeyHolder(Map<String, String> settings) {
    this(settings, HttpTransport.jdk(), Clock.systemUTC());
  }

  /**
   * Creates a holder over a caller-supplied transport, for example {@code HttpTransport.of(client)}
   * with a client that trusts a private CA.
   *
   * @param settings the server's settings, as {@link #OpenBaoKeyHolder(Map)} takes them
   * @param transport sends the HTTP requests
   * @param clock decides when cached login tokens are renewed
   * @throws BullaConfigurationException naming the first bad setting, never its value
   */
  public OpenBaoKeyHolder(Map<String, String> settings, HttpTransport transport, Clock clock) {
    this.server = Connection.server(NAME, KeySettings.of(settings));
    this.prefix = "openbao:" + server.address() + "/";
    this.client =
        new TransitClient(
            RetryingTransport.of(Objects.requireNonNull(transport, "transport")),
            Objects.requireNonNull(clock, "clock"));
  }

  /**
   * {@inheritDoc}
   *
   * <p>True for {@code openbao:<address>/<mount>/keys/<key>/versions/<n>} on this holder's address.
   */
  @Override
  public boolean holds(String ref) {
    return key(ref) != null;
  }

  /**
   * Refused: OpenBao Transit has no KEM keys.
   *
   * @throws BullaConfigurationException always
   */
  @Override
  public byte[] decapsulate(String keyName, String ref, byte[] ciphertext) {
    throw new BullaConfigurationException("OpenBao holds no KEM keys; it signs only");
  }

  /**
   * {@inheritDoc}
   *
   * <p>Reads the Transit key's metadata.
   *
   * @throws BullaConfigurationException if {@code alg} is not {@code ML-DSA-44}, {@code ML-DSA-65}
   *     or {@code ML-DSA-87}, or the Transit key is not of that parameter set's type
   * @throws KeyServiceUnavailableException if OpenBao is unreachable, sealed or throttled
   * @throws KeyUnusableException if OpenBao refused the read
   */
  @Override
  public SignatureScheme.Signer signer(
      String signerName, String ref, String alg, byte[] publicKey) {
    var needed = KEY_TYPES.get(alg);
    if (needed == null) {
      throw new BullaConfigurationException(
          "OpenBao signs only with ML-DSA-44, ML-DSA-65 and ML-DSA-87");
    }
    var key = Objects.requireNonNull(key(ref), "ref");
    var connection = server.at(key.group("mount"), key.group("key"));
    var type =
        client
            .keyInfo(signerName, connection)
            .string("type")
            .filter(t -> TYPE.matcher(t).matches())
            .orElse("of no known type");
    if (!needed.equals(type)) {
      throw new BullaConfigurationException(
          "the Transit key is " + type + "; " + alg + " needs " + needed);
    }
    var version = Integer.parseInt(key.group("version"));
    return new SignatureScheme.Signer() {
      @Override
      public byte[] sign(byte[] message) {
        return client.sign(signerName, connection, version, message);
      }

      @Override
      public String toString() {
        return "Signer[OpenBao]";
      }
    };
  }

  /** The reference's parts if this holder holds it, else null. */
  private Matcher key(String ref) {
    if (!ref.startsWith(prefix)) {
      return null;
    }
    var matcher = REF.matcher(ref.substring(prefix.length()));
    return matcher.matches()
            && Connection.PATH.matcher(matcher.group("mount")).matches()
            && Connection.NAME.matcher(matcher.group("key")).matches()
        ? matcher
        : null;
  }

  /** The server's address only. */
  @Override
  public String toString() {
    return "OpenBaoKeyHolder[" + server.address() + "]";
  }
}
