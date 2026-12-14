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

import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.openbao.client.OpenBaoClient;
import org.jwcarman.bulla.openbao.client.OpenBaoException;
import org.jwcarman.bulla.spi.PrivateKeyHolder;
import org.jwcarman.bulla.spi.SignatureScheme;

/**
 * Holds ML-DSA signing keys in OpenBao Transit, for core's own {@code ML-DSA-44}, {@code ML-DSA-65}
 * and {@code ML-DSA-87} signers: the signatures are exactly the schemes' own, so verifiers use the
 * public key locally and need no OpenBao access. OpenBao has no ML-KEM, so it holds no KEM keys.
 *
 * <p><b>The server</b> is an {@link OpenBaoClient}. The no-argument constructor, the one {@code
 * ServiceLoader} uses, shares the process's client from the environment with the OpenBao key
 * wrappers, as {@link OpenBaoTransitKeyWrapper} describes, so a held key needs no code. To use
 * another client, register {@code new OpenBaoKeyHolder(client)} with the builder's {@code
 * privateKeyHolder(...)}.
 *
 * <p><b>Reference.</b> A {@code private-key-ref} it {@link #holds} is {@code
 * openbao:<mount>/keys/<name>/versions/<n>}, for example {@code
 * openbao:transit/keys/signing/versions/1}. The version is required: Transit signs with the version
 * named, so rotating the key never changes the configured public key's signer.
 *
 * <p><b>Calls.</b> {@link #signer} reads the Transit key's metadata ({@code read} on {@code
 * <mount>/keys/<name>}) and refuses a key whose {@code type} is not the alg's {@code mldsa-44},
 * {@code mldsa-65} or {@code mldsa-87}. Signing calls {@code POST {address}/v1/{mount}/sign/{name}}
 * ({@code update} on {@code <mount>/sign/<name>}) with {@code {"input": base64(message),
 * "key_version": n}}. Errors map as for a data key ({@link OpenBaoErrors}). Requests retry and time
 * out as the client's do.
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

  private static final String PREFIX = "openbao:";
  private static final String VERSIONS = "/versions/";
  private static final Map<String, String> KEY_TYPES =
      Map.of("ML-DSA-44", "mldsa-44", "ML-DSA-65", "mldsa-65", "ML-DSA-87", "mldsa-87");
  private static final Pattern TYPE = Pattern.compile("[a-z0-9-]{1,32}");
  private static final Pattern VERSION = Pattern.compile("[1-9]\\d{0,8}");

  private final SharedClient client;

  /**
   * Creates a holder over the process's shared client from the environment, made on first use. This
   * is the constructor {@code ServiceLoader} uses.
   */
  public OpenBaoKeyHolder() {
    this(SharedClient.ENVIRONMENT);
  }

  /**
   * Creates a holder over a client.
   *
   * @param client the OpenBao server's client
   */
  public OpenBaoKeyHolder(OpenBaoClient client) {
    this(SharedClient.of(client));
  }

  OpenBaoKeyHolder(SharedClient client) {
    this.client = client;
  }

  /** A parsed reference. */
  private record Ref(TransitKeyPath path, int version) {}

  /**
   * {@inheritDoc}
   *
   * <p>True for {@code openbao:<mount>/keys/<name>/versions/<n>}. Makes no request.
   */
  @Override
  public boolean holds(String ref) {
    return parse(ref).isPresent();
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
   *     or {@code ML-DSA-87}, the Transit key is not of that parameter set's type, or the shared
   *     client cannot be made from the environment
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
    var key = parse(ref).orElseThrow();
    var transit = client.get().transit(key.path().mount());
    String type;
    try {
      type = transit.readKey(key.path().name()).type();
    } catch (OpenBaoException e) {
      throw OpenBaoErrors.onKeyRead(signerName, e);
    }
    if (!needed.equals(type)) {
      throw new BullaConfigurationException(
          "the Transit key is "
              + (TYPE.matcher(type).matches() ? type : "of no known type")
              + "; "
              + alg
              + " needs "
              + needed);
    }
    return new SignatureScheme.Signer() {
      @Override
      public byte[] sign(byte[] message) {
        try {
          return transit.sign(key.path().name(), key.version(), message);
        } catch (OpenBaoException e) {
          throw OpenBaoErrors.onDataKey(signerName, e);
        }
      }

      @Override
      public String toString() {
        return "Signer[OpenBao]";
      }
    };
  }

  /** The reference's parts if it is an OpenBao one, else empty. */
  private static Optional<Ref> parse(String ref) {
    var versions = ref.lastIndexOf(VERSIONS);
    if (!ref.startsWith(PREFIX) || versions < PREFIX.length()) {
      return Optional.empty();
    }
    var version = ref.substring(versions + VERSIONS.length());
    if (!VERSION.matcher(version).matches()) {
      return Optional.empty();
    }
    return TransitKeyPath.parse(ref.substring(PREFIX.length(), versions))
        .map(path -> new Ref(path, Integer.parseInt(version)));
  }

  @Override
  public String toString() {
    return "OpenBaoKeyHolder";
  }
}
