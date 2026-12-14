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
import com.azure.core.http.HttpPipeline;
import com.azure.core.http.HttpPipelineBuilder;
import com.azure.core.http.jdk.httpclient.JdkHttpClientBuilder;
import com.azure.core.http.policy.BearerTokenAuthenticationPolicy;
import com.azure.core.util.Context;
import com.azure.identity.DefaultAzureCredentialBuilder;
import com.azure.security.keyvault.keys.cryptography.CryptographyClient;
import com.azure.security.keyvault.keys.cryptography.CryptographyClientBuilder;
import com.azure.security.keyvault.keys.cryptography.models.DecryptParameters;
import com.azure.security.keyvault.keys.cryptography.models.DecryptResult;
import com.azure.security.keyvault.keys.cryptography.models.EncryptParameters;
import com.azure.security.keyvault.keys.cryptography.models.EncryptResult;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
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
 * The {@code AZURE-KV-AES-GCM-SHA256} key wrapper: each slot's key-wrapping key is 32 random bytes
 * encrypted with AES-256-GCM by an AES key in Azure Key Vault, an {@code oct-HSM} key in a Premium
 * vault or a key in a Managed HSM. The id names the mechanism because one Azure key allows several.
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
 * <p><b>Startup.</b> {@link #validate} checks the URL, then seals and opens a probe through the
 * vault, so a missing, disabled or expired key, a key that is not AES-256, one that does not allow
 * encrypt and decrypt, a missing role or an unreachable vault refuses startup with Key Vault's
 * answer in the message and the cause chained. It needs only the encrypt and decrypt permissions
 * ({@code Key Vault Crypto User}).
 *
 * <p><b>Client.</b> The no-arg constructor uses {@code DefaultAzureCredential} and the JDK's HTTP
 * client, both created on first use and kept for the life of the JVM. Each vault host gets one
 * pipeline that asks for a token scoped to its service ({@code https://vault.azure.net/.default},
 * for one) with the credential's own tenant, and does not retry: {@link
 * KeyServiceUnavailableException} is retryable, and an open falls through to the next slot.
 *
 * <p>Instances are thread-safe.
 */
public final class AzureKeyVaultKeyWrapper implements KeyWrapper {

  /** A key's URL without a version; groups: vault, service (vault or managedhsm), key. */
  static final Pattern KEY_URL =
      Pattern.compile(
          "https://([a-z0-9-]{3,24})\\.(vault|managedhsm)"
              + "\\.(?:azure\\.net|azure\\.cn|usgovcloudapi\\.net)/keys/([A-Za-z0-9-]{1,127})");

  private static final Pattern VERSION_ID = Pattern.compile("[0-9a-f]{32}");
  private static final String ALG = "AZURE-KV-AES-GCM-SHA256";
  private static final String VERSION = "version";
  private static final String IV = "iv";
  private static final String TAG = "tag";
  private static final String CIPHERTEXT = "ciphertext";
  private static final int IV_LENGTH = 12;
  private static final int TAG_LENGTH = 16;
  private static final SecureRandom RANDOM = new SecureRandom();

  private final Supplier<TokenCredential> credential;
  private final Supplier<HttpClient> httpClient;
  private final Map<String, HttpPipeline> pipelines = new ConcurrentHashMap<>();

  /**
   * Creates a wrapper over {@code DefaultAzureCredential} and the JDK's HTTP client, both created
   * on first use. This is the constructor {@code ServiceLoader} uses.
   */
  public AzureKeyVaultKeyWrapper() {
    this(Defaults::credential, Defaults::httpClient);
  }

  /**
   * Creates a wrapper over a caller-supplied credential and HTTP client, for other credentials,
   * proxies or timeouts. Register it with the builder's {@code keyWrapper(...)}.
   *
   * @param credential the credential that gets the tokens
   * @param httpClient the HTTP client
   */
  public AzureKeyVaultKeyWrapper(TokenCredential credential, HttpClient httpClient) {
    Objects.requireNonNull(credential, "credential");
    Objects.requireNonNull(httpClient, "httpClient");
    this(() -> credential, () -> httpClient);
  }

  private AzureKeyVaultKeyWrapper(
      Supplier<TokenCredential> credential, Supplier<HttpClient> httpClient) {
    this.credential = credential;
    this.httpClient = httpClient;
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
        throw new KeyUnusableException(key.name(), null);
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
    var probe = BindHash.of(new byte[32]);
    try {
      var created = newKwk(key, probe);
      created.kwk().close();
      recoverKwk(key, created.fields(), probe).kwk().close();
    } catch (KeyServiceUnavailableException | KeyUnusableException | EnvelopeOpenException e) {
      var detail = e.getCause() == null ? "an unexpected response" : e.getCause().getMessage();
      throw new BullaConfigurationException(
          "Key Vault could not encrypt and decrypt with the key (A256GCM): " + detail, e);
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

  /** A client for one key id, with or without a version, over the host's shared pipeline. */
  private CryptographyClient client(String keyId) {
    var host = keyId.substring("https://".length(), keyId.indexOf('/', "https://".length()));
    var pipeline =
        pipelines.computeIfAbsent(
            host,
            h ->
                new HttpPipelineBuilder()
                    .httpClient(httpClient.get())
                    .policies(
                        new BearerTokenAuthenticationPolicy(
                            credential.get(),
                            "https://" + h.substring(h.indexOf('.') + 1) + "/.default"))
                    .build());
    return new CryptographyClientBuilder()
        .pipeline(pipeline)
        .keyIdentifier(keyId)
        .disableKeyCaching()
        .buildClient();
  }

  /** The version id, if {@code kid} is a version of the key {@code keyUrl}. */
  private static Optional<String> versionOf(String keyUrl, String kid) {
    var prefix = keyUrl + "/";
    if (kid == null || !kid.startsWith(prefix)) {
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

  /** The default credential and HTTP client, created on first use and kept. */
  static final class Defaults {

    private static final TokenCredential CREDENTIAL = new DefaultAzureCredentialBuilder().build();
    private static final HttpClient HTTP_CLIENT = new JdkHttpClientBuilder().build();

    private Defaults() {}

    static TokenCredential credential() {
      return CREDENTIAL;
    }

    static HttpClient httpClient() {
      return HTTP_CLIENT;
    }
  }
}
