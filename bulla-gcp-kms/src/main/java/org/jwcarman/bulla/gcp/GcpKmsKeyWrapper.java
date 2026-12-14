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
package org.jwcarman.bulla.gcp;

import com.google.api.gax.rpc.ApiException;
import com.google.cloud.kms.v1.DecryptRequest;
import com.google.cloud.kms.v1.DecryptResponse;
import com.google.cloud.kms.v1.EncryptRequest;
import com.google.cloud.kms.v1.EncryptResponse;
import com.google.cloud.kms.v1.KeyManagementServiceClient;
import com.google.protobuf.ByteString;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.Kwk;
import org.jwcarman.bulla.spi.NewKwk;
import org.jwcarman.bulla.spi.RecoveredKwk;
import org.jwcarman.bulla.spi.SuiteHash;

/**
 * The {@code GCP-KMS-AES-256-GCM-SHA256} and {@code GCP-KMS-AES-256-GCM-SHA384} key wrappers: each
 * slot's key-wrapping key is 32 random bytes encrypted by a Cloud KMS symmetric key ({@code
 * ENCRYPT_DECRYPT}, {@code GOOGLE_SYMMETRIC_ENCRYPTION}, which is AES-256-GCM). The two differ only
 * in the slot hash, which the id's suffix names; use {@link Sha256} or {@link Sha384}.
 *
 * <p><b>Configuration.</b> {@code kid} is the crypto key's full resource name, {@code
 * projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>}, never a key version:
 * Cloud KMS encrypts with the key's primary version and records the version in the ciphertext, so
 * rotation needs no configuration change. There are no other settings.
 *
 * <p><b>Calls.</b> Sealing draws a fresh 32-byte KWK from a {@link SecureRandom} and calls {@code
 * Encrypt(name = kid, plaintext = KWK, additional_authenticated_data = bindHash)}; the {@code
 * ciphertext} is the slot's only field, {@code ciphertext} (1 to 6144 bytes). The response's {@code
 * name} must be a version of {@code kid}, else {@link KeyUnusableException}; its version number is
 * the key version. Opening calls {@code Decrypt(name = kid, ciphertext,
 * additional_authenticated_data = bindHash)}, which Cloud KMS refuses unless the associated data is
 * the same; the plaintext must be exactly 32 bytes, else the generic open failure. {@code Decrypt}
 * does not name the version used, so an opened slot reports none. Errors map per {@link GcpErrors};
 * a ciphertext or plaintext that fails the response's CRC32C (damage in transit) is {@link
 * KeyServiceUnavailableException}.
 *
 * <p><b>Client.</b> The no-arg constructor creates one client on first use, with the HTTP/JSON
 * transport and Application Default Credentials, and keeps it for the life of the JVM. A client
 * supplied through {@link Sha256#Sha256(KeyManagementServiceClient)} or {@link
 * Sha384#Sha384(KeyManagementServiceClient)} belongs to the caller, who closes it; the wrapper
 * never does.
 *
 * <p>Instances are thread-safe.
 */
public abstract sealed class GcpKmsKeyWrapper implements KeyWrapper
    permits GcpKmsKeyWrapper.Sha256, GcpKmsKeyWrapper.Sha384 {

  /** A crypto key's resource name; groups: project, location, key ring, key. */
  static final Pattern CRYPTO_KEY =
      Pattern.compile(
          "projects/([a-z0-9.:-]+)/locations/([a-z0-9-]+)"
              + "/keyRings/([A-Za-z0-9_-]{1,63})/cryptoKeys/([A-Za-z0-9_-]{1,63})");

  static final String VERSIONS = "/cryptoKeyVersions/";
  private static final Pattern VERSION_ID = Pattern.compile("[1-9]\\d{0,18}");
  private static final String CIPHERTEXT = "ciphertext";
  private static final int MAX_CIPHERTEXT_LENGTH = 6144;
  private static final SecureRandom RANDOM = new SecureRandom();

  private final String alg;
  private final SuiteHash hash;
  private final KmsClient client;

  private GcpKmsKeyWrapper(String alg, SuiteHash hash, KmsClient.Factory factory) {
    this.alg = alg;
    this.hash = hash;
    this.client = new KmsClient(factory);
  }

  /** The {@code GCP-KMS-AES-256-GCM-SHA256} key wrapper. */
  public static final class Sha256 extends GcpKmsKeyWrapper {

    /**
     * Creates a wrapper that creates its client on first use, with the HTTP/JSON transport and
     * Application Default Credentials. This is the constructor {@code ServiceLoader} uses.
     */
    public Sha256() {
      this(KeyManagementServiceClient::create);
    }

    /**
     * Creates a wrapper over a caller-supplied client, for other credentials, transports or
     * endpoints. Register it with the builder's {@code keyWrapper(...)}.
     *
     * @param client the client; the caller owns it and closes it, the wrapper never does
     */
    public Sha256(KeyManagementServiceClient client) {
      this(supplied(client));
    }

    Sha256(KmsClient.Factory factory) {
      super("GCP-KMS-AES-256-GCM-SHA256", SuiteHash.SHA_256, factory);
    }
  }

  /** The {@code GCP-KMS-AES-256-GCM-SHA384} key wrapper, for CNSA 2.0. */
  public static final class Sha384 extends GcpKmsKeyWrapper {

    /**
     * Creates a wrapper over a client created on first use, as {@link Sha256#Sha256()} does. This
     * is the constructor {@code ServiceLoader} uses.
     */
    public Sha384() {
      this(KeyManagementServiceClient::create);
    }

    /**
     * Creates a wrapper over a caller-supplied client, as {@link
     * Sha256#Sha256(KeyManagementServiceClient)} does.
     *
     * @param client the client; the caller owns it and closes it, the wrapper never does
     */
    public Sha384(KeyManagementServiceClient client) {
      this(supplied(client));
    }

    private Sha384(KmsClient.Factory factory) {
      super("GCP-KMS-AES-256-GCM-SHA384", SuiteHash.SHA_384, factory);
    }
  }

  private static KmsClient.Factory supplied(KeyManagementServiceClient client) {
    Objects.requireNonNull(client, "client");
    return _ -> client;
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
    var kwk = new byte[Kwk.LENGTH];
    RANDOM.nextBytes(kwk);
    try {
      var request =
          EncryptRequest.newBuilder()
              .setName(key.kid())
              .setPlaintext(ByteString.copyFrom(kwk))
              .setAdditionalAuthenticatedData(ByteString.copyFrom(bind.bytes()))
              .build();
      EncryptResponse response;
      try {
        response = client.get(key.name()).encrypt(request);
      } catch (ApiException e) {
        throw GcpErrors.onSeal(key.name(), e);
      }
      var ciphertext = response.getCiphertext().toByteArray();
      if (GcpErrors.corrupted(
          response.hasCiphertextCrc32C(), response.getCiphertextCrc32C().getValue(), ciphertext)) {
        throw new KeyServiceUnavailableException(key.name(), null);
      }
      var version = versionOf(key.kid(), response.getName());
      if (!validCiphertext(ciphertext) || version.isEmpty()) {
        throw new KeyUnusableException(key.name(), null);
      }
      return new NewKwk(Kwk.of(kwk), Fields.of(Map.of(CIPHERTEXT, ciphertext)), version);
    } finally {
      Arrays.fill(kwk, (byte) 0);
    }
  }

  @Override
  public RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind) {
    validateFields(fields);
    var request =
        DecryptRequest.newBuilder()
            .setName(key.kid())
            .setCiphertext(ByteString.copyFrom(fields.require(CIPHERTEXT)))
            .setAdditionalAuthenticatedData(ByteString.copyFrom(bind.bytes()))
            .build();
    DecryptResponse response;
    try {
      response = client.get(key.name()).decrypt(request);
    } catch (ApiException e) {
      throw GcpErrors.onOpen(key.name(), e);
    }
    var plaintext = response.getPlaintext().toByteArray();
    try {
      if (GcpErrors.corrupted(
          response.hasPlaintextCrc32C(), response.getPlaintextCrc32C().getValue(), plaintext)) {
        throw new KeyServiceUnavailableException(key.name(), null);
      }
      if (plaintext.length != Kwk.LENGTH) {
        throw new EnvelopeOpenException();
      }
      return new RecoveredKwk(Kwk.of(plaintext), Optional.empty());
    } finally {
      Arrays.fill(plaintext, (byte) 0);
    }
  }

  @Override
  public void validate(KeyRef key) {
    var names = key.settings().names();
    if (!names.isEmpty()) {
      throw new BullaConfigurationException(
          "unknown setting for key " + key.name() + ": " + names.first());
    }
    if (!CRYPTO_KEY.matcher(key.kid()).matches()) {
      throw new BullaConfigurationException(
          "kid must be a Cloud KMS crypto key name"
              + " (projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>),"
              + " not a key version");
    }
  }

  /** The location, key ring and key of the {@code kid}; never the project. */
  @Override
  public String describe(KeyRef key) {
    var matcher = CRYPTO_KEY.matcher(key.kid());
    if (!matcher.matches()) {
      return "";
    }
    return "location "
        + matcher.group(2)
        + ", key ring "
        + matcher.group(3)
        + ", key "
        + matcher.group(4);
  }

  @Override
  public void validateFields(Fields fields) {
    if (!Set.of(CIPHERTEXT).equals(fields.names())
        || !validCiphertext(fields.require(CIPHERTEXT))) {
      throw new EnvelopeOpenException();
    }
  }

  /** The version number, if {@code name} is a version of the crypto key {@code kid}. */
  private static Optional<String> versionOf(String kid, String name) {
    var prefix = kid + VERSIONS;
    if (!name.startsWith(prefix)) {
      return Optional.empty();
    }
    var id = name.substring(prefix.length());
    return VERSION_ID.matcher(id).matches() ? Optional.of(id) : Optional.empty();
  }

  private static boolean validCiphertext(byte[] ciphertext) {
    return ciphertext.length >= 1 && ciphertext.length <= MAX_CIPHERTEXT_LENGTH;
  }
}
