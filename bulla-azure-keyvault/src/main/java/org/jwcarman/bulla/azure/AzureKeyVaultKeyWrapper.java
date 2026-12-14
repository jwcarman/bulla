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
package org.jwcarman.bulla.azure;

import static java.nio.charset.StandardCharsets.US_ASCII;

import com.azure.core.credential.TokenCredential;
import com.azure.core.http.HttpClient;
import com.azure.core.http.jdk.httpclient.JdkHttpClientBuilder;
import com.azure.core.http.policy.ExponentialBackoffOptions;
import com.azure.core.http.policy.RetryOptions;
import com.azure.core.util.Context;
import com.azure.identity.DefaultAzureCredentialBuilder;
import com.azure.security.keyvault.keys.cryptography.CryptographyClient;
import com.azure.security.keyvault.keys.cryptography.CryptographyClientBuilder;
import com.azure.security.keyvault.keys.cryptography.models.DecryptParameters;
import com.azure.security.keyvault.keys.cryptography.models.DecryptResult;
import com.azure.security.keyvault.keys.cryptography.models.EncryptParameters;
import com.azure.security.keyvault.keys.cryptography.models.EncryptResult;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;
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
 * The {@code AZURE-KV-AES-256-GCM-SHA256} and {@code AZURE-KV-AES-256-GCM-SHA384} key wrappers:
 * each slot's key-wrapping key is 32 random bytes encrypted with AES-256-GCM by an AES key in Azure
 * Key Vault, an {@code oct-HSM} key in a Premium vault or a key in a Managed HSM. The two differ
 * only in the slot hash, which the id's suffix names; use {@link Sha256} or {@link Sha384}.
 *
 * <p><b>Configuration.</b> {@code kid} is the key's URL without a version, {@code
 * https://<vault>.vault.azure.net/keys/<name>} or {@code
 * https://<hsm>.managedhsm.azure.net/keys/<name>} (also {@code azure.cn} and {@code
 * usgovcloudapi.net}). Sealing uses the key's current version and the slot records it, so rotation
 * needs no configuration change. There are no other settings.
 *
 * <p><b>Calls.</b> Sealing draws a fresh 32-byte KWK from a {@link SecureRandom} and calls {@code
 * encrypt} on the key with {@code alg = A256GCM}, the KWK as {@code value} and the bind hash as
 * {@code aad}; the HSM chooses the IV, and the caller must not send one. The response's {@code kid}
 * must be a version of the key, else {@link KeyUnusableException}. The slot stores that {@code
 * version} (32 lowercase hex characters), the {@code iv} (12 bytes), the {@code tag} (16) and the
 * {@code ciphertext} (32). Opening calls {@code decrypt} on that version with the IV, tag,
 * ciphertext and the bind hash as AAD, which Key Vault refuses unless all are unchanged; the
 * plaintext must be exactly 32 bytes, else the generic open failure. Both report the version.
 * Errors map per {@link AzureErrors}. Every operation runs in the vault: the SDK's local
 * cryptography (which would first read the key) is turned off.
 *
 * <p><b>Startup.</b> {@link #validate} checks the URL and the settings and never calls Key Vault,
 * so an open-only service needs only the decrypt permission and needn't reach the vault to start. A
 * missing, disabled or expired key, one that is not AES-256 or doesn't allow the operation, or a
 * missing role shows on first use as {@link KeyUnusableException}, with Key Vault's answer as the
 * cause.
 *
 * <p><b>Client.</b> Each call builds a {@link CryptographyClient} the SDK's standard way, with the
 * credential and HTTP client, which is cheap and does no I/O, so a slot's version is never kept.
 * The SDK's pipeline finds the tenant and scope from Key Vault's challenge and retries throttling,
 * server errors and network failures once, after its backoff (about 0.8 seconds) or the service's
 * {@code Retry-After}. The no-arg constructor uses {@code DefaultAzureCredential} and the JDK's
 * HTTP client with a 10-second response timeout, both created on first use and kept for the life of
 * the JVM; a vault that never answers fails a call in about 21 seconds, well within 30, as {@link
 * KeyServiceUnavailableException}, and an open falls through to the next slot.
 *
 * <p>Instances are thread-safe.
 */
public abstract sealed class AzureKeyVaultKeyWrapper implements KeyWrapper
    permits AzureKeyVaultKeyWrapper.Sha256, AzureKeyVaultKeyWrapper.Sha384 {

  /** A key's URL without a version; groups: vault, service (vault or managedhsm), key. */
  static final Pattern KEY_URL =
      Pattern.compile(
          "https://([a-z0-9-]{3,24})\\.(vault|managedhsm)"
              + "\\.(?:azure\\.net|azure\\.cn|usgovcloudapi\\.net)/keys/([A-Za-z0-9-]{1,127})");

  private static final Pattern VERSION_ID = Pattern.compile("[0-9a-f]{32}");
  private static final String VERSION = "version";
  private static final String IV = "iv";
  private static final String TAG = "tag";
  private static final String CIPHERTEXT = "ciphertext";
  private static final int IV_LENGTH = 12;
  private static final int TAG_LENGTH = 16;
  private static final SecureRandom RANDOM = new SecureRandom();

  /**
   * One retry, after the SDK's backoff (about 0.8 seconds) or the service's {@code Retry-After}.
   */
  private static final RetryOptions RETRY =
      new RetryOptions(new ExponentialBackoffOptions().setMaxRetries(1));

  private final String alg;
  private final SuiteHash hash;
  private final Supplier<TokenCredential> credential;
  private final Supplier<HttpClient> httpClient;

  private AzureKeyVaultKeyWrapper(
      String alg,
      SuiteHash hash,
      Supplier<TokenCredential> credential,
      Supplier<HttpClient> httpClient) {
    this.alg = alg;
    this.hash = hash;
    this.credential = credential;
    this.httpClient = httpClient;
  }

  /** The {@code AZURE-KV-AES-256-GCM-SHA256} key wrapper. */
  public static final class Sha256 extends AzureKeyVaultKeyWrapper {

    /**
     * Creates a wrapper over {@code DefaultAzureCredential} and the JDK's HTTP client, both created
     * on first use. This is the constructor {@code ServiceLoader} uses.
     */
    public Sha256() {
      super(
          "AZURE-KV-AES-256-GCM-SHA256",
          SuiteHash.SHA_256,
          Defaults::credential,
          Defaults::httpClient);
    }

    /**
     * Creates a wrapper over a caller-supplied credential and HTTP client, for other credentials,
     * proxies or timeouts. Register it with the builder's {@code keyWrapper(...)}.
     *
     * @param credential the credential that gets the tokens
     * @param httpClient the HTTP client
     */
    public Sha256(TokenCredential credential, HttpClient httpClient) {
      super(
          "AZURE-KV-AES-256-GCM-SHA256",
          SuiteHash.SHA_256,
          supplied(credential, "credential"),
          supplied(httpClient, "httpClient"));
    }
  }

  /** The {@code AZURE-KV-AES-256-GCM-SHA384} key wrapper, for CNSA 2.0. */
  public static final class Sha384 extends AzureKeyVaultKeyWrapper {

    /**
     * Creates a wrapper over the default credential and HTTP client, as {@link Sha256#Sha256()}
     * does. This is the constructor {@code ServiceLoader} uses.
     */
    public Sha384() {
      super(
          "AZURE-KV-AES-256-GCM-SHA384",
          SuiteHash.SHA_384,
          Defaults::credential,
          Defaults::httpClient);
    }

    /**
     * Creates a wrapper over a caller-supplied credential and HTTP client, as {@link
     * Sha256#Sha256(TokenCredential, HttpClient)} does.
     *
     * @param credential the credential that gets the tokens
     * @param httpClient the HTTP client
     */
    public Sha384(TokenCredential credential, HttpClient httpClient) {
      super(
          "AZURE-KV-AES-256-GCM-SHA384",
          SuiteHash.SHA_384,
          supplied(credential, "credential"),
          supplied(httpClient, "httpClient"));
    }
  }

  private static <T> Supplier<T> supplied(T value, String name) {
    Objects.requireNonNull(value, name);
    return () -> value;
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
      EncryptResult result;
      try {
        result =
            client(key.kid())
                .encrypt(
                    EncryptParameters.createA256GcmParameters(kwk, bind.bytes()), Context.NONE);
      } catch (RuntimeException e) {
        throw AzureErrors.onSeal(key.name(), e);
      }
      var version = versionOf(key.kid(), result.getKeyId());
      var fields =
          Map.of(
              IV, nonNull(result.getIv()),
              TAG, nonNull(result.getAuthenticationTag()),
              CIPHERTEXT, nonNull(result.getCipherText()));
      if (version.isEmpty() || !validLengths(fields)) {
        throw new KeyUnusableException(
            key.name(),
            new IllegalStateException(
                "Key Vault's encrypt response named another key or had fields of the wrong length"));
      }
      return new NewKwk(
          Kwk.of(kwk),
          Fields.of(
              Map.of(
                  VERSION, version.get().getBytes(US_ASCII),
                  IV, fields.get(IV),
                  TAG, fields.get(TAG),
                  CIPHERTEXT, fields.get(CIPHERTEXT))),
          version);
    } finally {
      Arrays.fill(kwk, (byte) 0);
    }
  }

  @Override
  public RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind) {
    validateFields(fields);
    var version = new String(fields.require(VERSION), US_ASCII);
    DecryptResult result;
    try {
      result =
          client(key.kid() + "/" + version)
              .decrypt(
                  DecryptParameters.createA256GcmParameters(
                      fields.require(CIPHERTEXT),
                      fields.require(IV),
                      fields.require(TAG),
                      bind.bytes()),
                  Context.NONE);
    } catch (RuntimeException e) {
      throw AzureErrors.onOpen(key.name(), e);
    }
    var plaintext = nonNull(result.getPlainText());
    try {
      if (plaintext.length != Kwk.LENGTH) {
        throw new EnvelopeOpenException();
      }
      return new RecoveredKwk(Kwk.of(plaintext), Optional.of(version));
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
    if (!KEY_URL.matcher(key.kid()).matches()) {
      throw new BullaConfigurationException(
          "kid must be a Key Vault or Managed HSM key URL without a version"
              + " (https://<vault>.vault.azure.net/keys/<name>)");
    }
  }

  /** The vault and key names of the {@code kid}. */
  @Override
  public String describe(KeyRef key) {
    var matcher = KEY_URL.matcher(key.kid());
    if (!matcher.matches()) {
      return "";
    }
    var kind = matcher.group(2).equals("vault") ? "vault " : "managed HSM ";
    return kind + matcher.group(1) + ", key " + matcher.group(3);
  }

  @Override
  public void validateFields(Fields fields) {
    if (!Set.of(VERSION, IV, TAG, CIPHERTEXT).equals(fields.names())
        || !VERSION_ID.matcher(new String(fields.require(VERSION), US_ASCII)).matches()
        || !validLengths(
            Map.of(
                IV, fields.require(IV),
                TAG, fields.require(TAG),
                CIPHERTEXT, fields.require(CIPHERTEXT)))) {
      throw new EnvelopeOpenException();
    }
  }

  /** A fresh client for one key id, with or without a version. */
  private CryptographyClient client(String keyId) {
    return new CryptographyClientBuilder()
        .credential(credential.get())
        .httpClient(httpClient.get())
        .retryOptions(RETRY)
        .keyIdentifier(keyId)
        .disableKeyCaching()
        .buildClient();
  }

  /**
   * The version id, if {@code kid} is a version of the key {@code keyUrl}. Key Vault's key names
   * are case-insensitive and its {@code kid} has the name as stored, so case is ignored.
   */
  private static Optional<String> versionOf(String keyUrl, String kid) {
    var prefix = keyUrl + "/";
    if (kid == null || !kid.regionMatches(true, 0, prefix, 0, prefix.length())) {
      return Optional.empty();
    }
    var id = kid.substring(prefix.length());
    return VERSION_ID.matcher(id).matches() ? Optional.of(id) : Optional.empty();
  }

  private static boolean validLengths(Map<String, byte[]> fields) {
    return fields.get(IV).length == IV_LENGTH
        && fields.get(TAG).length == TAG_LENGTH
        && fields.get(CIPHERTEXT).length == Kwk.LENGTH;
  }

  private static byte[] nonNull(byte[] bytes) {
    return bytes == null ? new byte[0] : bytes;
  }

  /**
   * The default credential and HTTP client, created on first use and kept. A failure to create them
   * is an ordinary exception, so the call fails as {@link KeyServiceUnavailableException} and the
   * next call tries again.
   */
  static final class Defaults {

    static final Duration RESPONSE_TIMEOUT = Duration.ofSeconds(10);
    private static TokenCredential credential;
    private static HttpClient httpClient;

    private Defaults() {}

    static synchronized TokenCredential credential() {
      if (credential == null) {
        credential = new DefaultAzureCredentialBuilder().build();
      }
      return credential;
    }

    static synchronized HttpClient httpClient() {
      if (httpClient == null) {
        httpClient = new JdkHttpClientBuilder().responseTimeout(RESPONSE_TIMEOUT).build();
      }
      return httpClient;
    }
  }
}
