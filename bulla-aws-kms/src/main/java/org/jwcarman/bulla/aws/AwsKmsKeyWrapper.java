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
package org.jwcarman.bulla.aws;

import java.time.Duration;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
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
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.core.exception.SdkException;
import software.amazon.awssdk.http.urlconnection.UrlConnectionHttpClient;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.DecryptRequest;
import software.amazon.awssdk.services.kms.model.DecryptResponse;
import software.amazon.awssdk.services.kms.model.DescribeKeyRequest;
import software.amazon.awssdk.services.kms.model.GenerateDataKeyRequest;
import software.amazon.awssdk.services.kms.model.GenerateDataKeyResponse;

/**
 * The {@code AWS-KMS-SHA256} key wrapper: each slot's key-wrapping key is a 32-byte data key from
 * an AWS KMS symmetric encryption key.
 *
 * <p><b>Configuration.</b> {@code kid} must be a key ARN ({@code
 * arn:aws:kms:<region>:<account>:key/<id>}), never an alias: an alias can be retargeted, which
 * would look like tampering. The one optional setting, {@code call-as}, is the key Bulla actually
 * calls, and its Region chooses the endpoint; it defaults to {@code kid}. It may be a key ARN or an
 * alias ARN; an alias is resolved once, by {@link #validate(KeyRef)} with {@code DescribeKey}, and
 * the resolved key ARN is used from then on. The resolved key must be the same key as {@code kid}:
 * same partition, account and key id, and the same Region unless the key id starts with {@code
 * mrk-} (a multi-Region key, whose replicas share the id). So retargeting an alias can never point
 * Bulla at a different key, and a single-Region key called in the wrong Region fails at startup.
 * Any other setting is refused. Multi-Region {@code equivalents} are handled by core: a slot naming
 * an equivalent selects this key, and this wrapper always calls {@code call-as}.
 *
 * <p><b>Calls.</b> Sealing calls {@code GenerateDataKey(KeyId = call-as ARN, NumberOfBytes = 32,
 * EncryptionContext = {"bulla:bind": hex(bindHash)})}; the plaintext is the KWK and the {@code
 * CiphertextBlob} is the slot's only field, {@code blob} (1 to 6144 bytes). Opening calls {@code
 * Decrypt} with the same {@code KeyId}, the blob and the same encryption context; the plaintext
 * must be exactly 32 bytes and the response's {@code KeyId} must be the {@code call-as} ARN, else
 * the generic open failure. The same {@code KeyId} check applies on seal, where a mismatch is
 * {@link KeyUnusableException}. {@link RecoveredKwk#kid()} reports the {@code KeyId} KMS returned.
 * The key version is the response's {@code KeyMaterialId}, when present. Errors map per {@link
 * AwsErrors}.
 *
 * <p><b>Verified against the AWS documentation (via Context7, 2026-12-13).</b>
 *
 * <ul>
 *   <li>{@code KeyMaterialId}: present in {@code GenerateDataKey} and {@code Decrypt} responses
 *       (KMS API Reference, API_GenerateDataKey and API_Decrypt, Response Elements): "the
 *       identifier of the key material used", 64 lowercase hex characters; on {@code Decrypt}
 *       "present only when the operation uses a symmetric encryption KMS key"; omitted on both when
 *       the request has a {@code Recipient}, which Bulla never sends. Treated as optional.
 *   <li>{@code Decrypt} returns {@code KeyId}, "the Amazon Resource Name (key ARN) of the KMS key
 *       that was used to decrypt the ciphertext" (API_Decrypt).
 *   <li>Encryption context: Bulla sends one pair, a 10-character key and a 64-character value. The
 *       documentation found limits a grant's encryption-context constraint to 8 pairs of at most
 *       384 characters per value (KMS Developer Guide, grant constraints); Bulla is far below any
 *       limit and never needs a grant constraint.
 *   <li>Hybrid post-quantum TLS: the SDK's Apache, Netty and URL-connection HTTP clients "use the
 *       Java TLS stack"; only the CRT client has its own TLS stack and a {@code
 *       postQuantumTlsEnabled} option (SDK for Java developer guide, "Working with TLS"). This
 *       module uses the URL-connection client, so the JDK negotiates the key exchange. Verified on
 *       JDK 25.0.5, which offers {@code X25519MLKEM768} first by default (checked with {@code
 *       SSLContext.getDefault().getDefaultSSLParameters().getNamedGroups()}); this depends on the
 *       JDK build, and there is nothing to enable in the SDK.
 *   <li>Timeouts: {@code ClientOverrideConfiguration.apiCallAttemptTimeout} bounds each HTTP
 *       attempt and {@code apiCallTimeout} the whole call including retries; both are disabled by
 *       default (SDK for Java v2 BestPractices.md, "Utilize timeout configurations"). The default
 *       clients set 10 seconds per attempt and 30 seconds overall, so a slow Region fails as {@code
 *       KeyServiceUnavailableException} and an open falls through to the next slot.
 * </ul>
 *
 * <p><b>Clients.</b> One {@link KmsClient} per Region is created on first use and kept. Clients the
 * no-arg constructor builds live for the life of the JVM and are never closed. Clients supplied
 * through {@link #AwsKmsKeyWrapper(Function)} belong to the caller, who closes them when the
 * wrapper is no longer used; the wrapper never closes them. A factory that returns {@code null}
 * makes the call fail with {@link KeyServiceUnavailableException} (and {@link #validate} with
 * {@link BullaConfigurationException}), never a {@code NullPointerException}.
 *
 * <p>Instances are thread-safe.
 */
public final class AwsKmsKeyWrapper implements KeyWrapper {

  private static final String ALG = "AWS-KMS-SHA256";
  private static final String CALL_AS = "call-as";
  private static final String BLOB = "blob";
  private static final String BIND_CONTEXT_KEY = "bulla:bind";
  private static final int MAX_BLOB_LENGTH = 6144;
  private static final String MULTI_REGION_PREFIX = "mrk-";
  static final Duration ATTEMPT_TIMEOUT = Duration.ofSeconds(10);
  static final Duration CALL_TIMEOUT = Duration.ofSeconds(30);

  private final Function<Region, KmsClient> clientFactory;
  private final Map<Region, KmsClient> clients = new ConcurrentHashMap<>();
  private final Map<String, String> resolvedAliases = new ConcurrentHashMap<>();

  /**
   * Creates a wrapper that builds one client per Region with the SDK's default credentials chain,
   * the URL-connection HTTP client, and timeouts of 10 seconds per attempt and 30 seconds per call.
   * The clients live for the life of the JVM. This is the constructor {@code ServiceLoader} uses.
   */
  public AwsKmsKeyWrapper() {
    this(AwsKmsKeyWrapper::defaultClient);
  }

  /**
   * Creates a wrapper over caller-supplied clients, for custom credentials, HTTP clients or
   * endpoints. Register it with the builder's {@code keyWrapper(...)}.
   *
   * @param clients builds the client for a Region; called at most once per Region. The caller owns
   *     the clients it returns and closes them; the wrapper never does.
   */
  public AwsKmsKeyWrapper(Function<Region, KmsClient> clients) {
    this.clientFactory = Objects.requireNonNull(clients, "clients");
  }

  static KmsClient defaultClient(Region region) {
    return KmsClient.builder()
        .region(region)
        .httpClientBuilder(UrlConnectionHttpClient.builder())
        .overrideConfiguration(
            o -> o.apiCallAttemptTimeout(ATTEMPT_TIMEOUT).apiCallTimeout(CALL_TIMEOUT))
        .build();
  }

  @Override
  public String alg() {
    return ALG;
  }

  @Override
  public SuiteHash hash() {
    return SuiteHash.SHA_256;
  }

  /**
   * Returns true: a multi-Region key's replicas have other key ARNs, which may be listed as
   * equivalents.
   *
   * @return true
   */
  @Override
  public boolean allowsEquivalents() {
    return true;
  }

  @Override
  public NewKwk newKwk(KeyRef key, BindHash bind) {
    var target = target(key);
    var request =
        GenerateDataKeyRequest.builder()
            .keyId(target.arn())
            .numberOfBytes(Kwk.LENGTH)
            .encryptionContext(context(bind))
            .build();
    GenerateDataKeyResponse response;
    try {
      response = client(target, key.name()).generateDataKey(request);
    } catch (SdkException e) {
      throw AwsErrors.onSeal(key.name(), e);
    }
    var plaintext = unsafeBytes(response.plaintext());
    try {
      var blob = unsafeBytes(response.ciphertextBlob());
      if (plaintext.length != Kwk.LENGTH
          || !validBlob(blob)
          || !target.arn().equals(response.keyId())) {
        throw new KeyUnusableException(key.name(), null);
      }
      return new NewKwk(
          Kwk.of(plaintext),
          Fields.of(Map.of(BLOB, blob)),
          Optional.ofNullable(response.keyMaterialId()));
    } finally {
      Arrays.fill(plaintext, (byte) 0);
    }
  }

  @Override
  public RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind) {
    validateFields(fields);
    var target = target(key);
    var request =
        DecryptRequest.builder()
            .keyId(target.arn())
            .ciphertextBlob(SdkBytes.fromByteArray(fields.require(BLOB)))
            .encryptionContext(context(bind))
            .build();
    DecryptResponse response;
    try {
      response = client(target, key.name()).decrypt(request);
    } catch (SdkException e) {
      throw AwsErrors.onOpen(key.name(), e);
    }
    var plaintext = unsafeBytes(response.plaintext());
    try {
      if (plaintext.length != Kwk.LENGTH || !target.arn().equals(response.keyId())) {
        throw new EnvelopeOpenException();
      }
      return new RecoveredKwk(Kwk.of(plaintext), Optional.ofNullable(response.keyMaterialId()));
    } finally {
      Arrays.fill(plaintext, (byte) 0);
    }
  }

  @Override
  public void validate(KeyRef key) {
    for (var name : key.settings().names()) {
      if (!CALL_AS.equals(name)) {
        throw new BullaConfigurationException(
            "unknown setting for key " + key.name() + ": " + name);
      }
    }
    var kid =
        KmsArn.parse(key.kid())
            .filter(KmsArn::isKey)
            .orElseThrow(() ->
                new BullaConfigurationException(
                    "kid must be a KMS key ARN (arn:aws:kms:<region>:<account>:key/<id>),"
                        + " not an alias or a bare key id"));
    var configured = key.settings().optional(CALL_AS);
    if (configured.isEmpty()) {
      return;
    }
    var callAs =
        KmsArn.parse(configured.get())
            .orElseThrow(() ->
                new BullaConfigurationException("call-as must be a KMS key ARN or alias ARN"));
    var resolved = callAs.isKey() ? callAs : resolve(key, callAs);
    if (!resolved.sameAccount(kid)) {
      throw new BullaConfigurationException(
          "call-as must be a key in the same account and partition as kid");
    }
    if (!resolved.sameKey(kid)) {
      throw new BullaConfigurationException(
          "call-as must name the same key as kid (the same key id, and the same Region unless"
              + " it is a multi-Region mrk- key)");
    }
    if (!callAs.isKey()) {
      resolvedAliases.put(callAs.arn(), resolved.arn());
    }
  }

  /**
   * The Region and key id of the {@code kid}, and of {@code call-as} (a key id or an alias name)
   * when set. Never a full ARN or the account id; nothing for a {@code kid} that is not a key ARN.
   */
  @Override
  public String describe(KeyRef key) {
    var callAs =
        key.settings()
            .optional(CALL_AS)
            .flatMap(KmsArn::parse)
            .map(arn -> ", call-as " + arn.where())
            .orElse("");
    return KmsArn.parse(key.kid())
        .filter(KmsArn::isKey)
        .map(kid -> kid.where() + callAs)
        .orElse("");
  }

  @Override
  public void validateFields(Fields fields) {
    if (!Set.of(BLOB).equals(fields.names()) || !validBlob(fields.require(BLOB))) {
      throw new EnvelopeOpenException();
    }
  }

  private KmsArn resolve(KeyRef key, KmsArn alias) {
    String arn;
    try {
      var request = DescribeKeyRequest.builder().keyId(alias.arn()).build();
      arn = client(alias, key.name()).describeKey(request).keyMetadata().arn();
    } catch (SdkException | KeyServiceUnavailableException e) {
      throw new BullaConfigurationException(
          "call-as alias could not be resolved with DescribeKey: " + e.getClass().getSimpleName());
    }
    return KmsArn.parse(arn)
        .filter(KmsArn::isKey)
        .orElseThrow(
            () -> new BullaConfigurationException("call-as alias did not resolve to a key ARN"));
  }

  /** The key ARN to call: {@code call-as} (resolved if an alias), else {@code kid}. */
  private KmsArn target(KeyRef key) {
    var configured = key.settings().optional(CALL_AS).orElse(key.kid());
    return KmsArn.parse(resolvedAliases.getOrDefault(configured, configured))
        .filter(KmsArn::isKey)
        .orElseThrow(() -> new KeyUnusableException(key.name(), null));
  }

  private KmsClient client(KmsArn arn, String keyName) {
    var client = clients.computeIfAbsent(Region.of(arn.region()), clientFactory);
    if (client == null) {
      throw new KeyServiceUnavailableException(
          keyName, new IllegalStateException("the KmsClient factory returned null"));
    }
    return client;
  }

  /** The number of Region clients created so far; for tests. */
  int clientCount() {
    return clients.size();
  }

  private static Map<String, String> context(BindHash bind) {
    return Map.of(BIND_CONTEXT_KEY, bind.hex());
  }

  private static boolean validBlob(byte[] blob) {
    return blob.length >= 1 && blob.length <= MAX_BLOB_LENGTH;
  }

  /** The response's own array, so wiping it also wipes the response; empty if absent. */
  private static byte[] unsafeBytes(SdkBytes bytes) {
    return bytes == null ? new byte[0] : bytes.asByteArrayUnsafe();
  }

  /**
   * A parsed KMS key or alias ARN.
   *
   * @param arn the whole ARN
   * @param partition the partition, such as {@code aws} or {@code aws-cn}
   * @param region the Region
   * @param account the 12-digit account id
   * @param resource the key id, or the alias name
   * @param isKey whether it names a key (else an alias)
   */
  private record KmsArn(
      String arn, String partition, String region, String account, String resource, boolean isKey) {

    private static final Pattern PATTERN =
        Pattern.compile(
            "arn:(aws[a-z-]*):kms:([a-z]{2}(?:-[a-z]++)++-\\d+):(\\d{12}):"
                + "(?:(key)/([a-z0-9-]+)|alias/([A-Za-z0-9/_-]+))");

    static Optional<KmsArn> parse(String arn) {
      var matcher = PATTERN.matcher(arn);
      if (!matcher.matches()) {
        return Optional.empty();
      }
      var isKey = matcher.group(4) != null;
      return Optional.of(
          new KmsArn(
              arn,
              matcher.group(1),
              matcher.group(2),
              matcher.group(3),
              matcher.group(isKey ? 5 : 6),
              isKey));
    }

    /** The Region and the key id or alias name: no partition and no account. */
    String where() {
      return "region " + region + ", " + (isKey ? "key " : "alias ") + resource;
    }

    boolean sameAccount(KmsArn other) {
      return partition.equals(other.partition) && account.equals(other.account);
    }

    boolean sameKey(KmsArn other) {
      return resource.equals(other.resource)
          && (region.equals(other.region) || resource.startsWith(MULTI_REGION_PREFIX));
    }
  }
}
