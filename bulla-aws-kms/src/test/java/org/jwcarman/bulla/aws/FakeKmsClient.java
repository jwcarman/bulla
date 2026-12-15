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

import static java.nio.charset.StandardCharsets.UTF_8;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.MLDSASigner;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.core.exception.SdkException;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.DecapsulateRequest;
import software.amazon.awssdk.services.kms.model.DecapsulateResponse;
import software.amazon.awssdk.services.kms.model.DecryptRequest;
import software.amazon.awssdk.services.kms.model.DecryptResponse;
import software.amazon.awssdk.services.kms.model.DescribeKeyRequest;
import software.amazon.awssdk.services.kms.model.DescribeKeyResponse;
import software.amazon.awssdk.services.kms.model.DisabledException;
import software.amazon.awssdk.services.kms.model.EncapsulationAlgorithmSpec;
import software.amazon.awssdk.services.kms.model.GenerateDataKeyRequest;
import software.amazon.awssdk.services.kms.model.GenerateDataKeyResponse;
import software.amazon.awssdk.services.kms.model.IncorrectKeyException;
import software.amazon.awssdk.services.kms.model.InvalidCiphertextException;
import software.amazon.awssdk.services.kms.model.KeyMetadata;
import software.amazon.awssdk.services.kms.model.MessageType;
import software.amazon.awssdk.services.kms.model.NotFoundException;
import software.amazon.awssdk.services.kms.model.SignRequest;
import software.amazon.awssdk.services.kms.model.SignResponse;
import software.amazon.awssdk.services.kms.model.SigningAlgorithmSpec;

/**
 * An in-memory {@link KmsClient} for tests. Each key (or multi-Region key family) has its own
 * AES-256 secret; {@code GenerateDataKey} AES-GCM-encrypts the data key under it with the
 * encryption context as AAD, so {@code Decrypt} with another context, another key or a damaged blob
 * fails like KMS. Responses carry the fake's own record of the key's ARN, not the request's text,
 * and can be scripted to report a different {@code KeyId}. Any call on a key can be scripted to
 * throw any SDK exception. Requests are recorded. Thread-safe.
 *
 * <p>ML-KEM keys decapsulate with the JDK's ML-KEM. ML-DSA keys sign an {@code EXTERNAL_MU} request
 * with Bouncy Castle's external-mu signing, since the JDK has none; tests verify the signatures
 * with the JDK's ML-DSA, which checks the mu Bulla computed.
 */
final class FakeKmsClient implements KmsClient {

  private static final SecureRandom RANDOM = new SecureRandom();
  private static final int NONCE_LENGTH = 12;
  private static final int TAG_BITS = 128;

  private final Map<String, String> families = new HashMap<>();
  private final Map<String, String> reportedKeyIds = new HashMap<>();
  private final Map<String, byte[]> secrets = new HashMap<>();
  private final Map<String, String> aliases = new HashMap<>();
  private final Set<String> disabled = new HashSet<>();
  private final Map<String, SdkException> failures = new HashMap<>();
  private final List<GenerateDataKeyRequest> generateRequests = new ArrayList<>();
  private final List<DecryptRequest> decryptRequests = new ArrayList<>();
  private final List<DescribeKeyRequest> describeRequests = new ArrayList<>();
  private final Map<String, KeyPair> kemKeys = new HashMap<>();
  private final Map<String, MLDSAPrivateKeyParameters> dsaKeys = new HashMap<>();
  private final List<DecapsulateRequest> decapsulateRequests = new ArrayList<>();
  private final List<SignRequest> signRequests = new ArrayList<>();

  /** Adds a key with its own secret. */
  synchronized FakeKmsClient key(String arn) {
    var secret = new byte[32];
    RANDOM.nextBytes(secret);
    families.put(arn, arn);
    secrets.put(arn, secret);
    return this;
  }

  /** Adds a multi-Region replica that shares the key material of {@code primaryArn}. */
  synchronized FakeKmsClient replica(String arn, String primaryArn) {
    families.put(arn, families.get(primaryArn));
    return this;
  }

  /** Adds an ML-KEM key ({@code ENCAPSULATE_DECAPSULATE}) holding a JDK key pair. */
  synchronized FakeKmsClient mlKem(String arn, KeyPair pair) {
    kemKeys.put(arn, pair);
    return this;
  }

  /** Adds an ML-DSA key ({@code SIGN_VERIFY}) holding a Bouncy Castle private key. */
  synchronized FakeKmsClient mlDsa(String arn, MLDSAPrivateKeyParameters key) {
    dsaKeys.put(arn, key);
    return this;
  }

  synchronized List<DecapsulateRequest> decapsulateRequests() {
    return List.copyOf(decapsulateRequests);
  }

  synchronized List<SignRequest> signRequests() {
    return List.copyOf(signRequests);
  }

  @Override
  public synchronized DecapsulateResponse decapsulate(DecapsulateRequest request) {
    decapsulateRequests.add(request);
    var pair = usable(kemKeys, request.keyId());
    if (request.encapsulationAlgorithm() != EncapsulationAlgorithmSpec.ML_KEM) {
      throw new IllegalArgumentException("only ML_KEM");
    }
    byte[] secret;
    try {
      secret =
          KEM.getInstance("ML-KEM")
              .newDecapsulator(pair.getPrivate())
              .decapsulate(request.sharedSecretCiphertextBlob().asByteArray())
              .getEncoded();
    } catch (GeneralSecurityException _) {
      throw invalidCiphertext();
    }
    return DecapsulateResponse.builder()
        .keyId(reportedKeyIds.getOrDefault(request.keyId(), request.keyId()))
        .sharedSecret(SdkBytes.fromByteArray(secret))
        .encapsulationAlgorithm(EncapsulationAlgorithmSpec.ML_KEM)
        .build();
  }

  @Override
  public synchronized SignResponse sign(SignRequest request) {
    signRequests.add(request);
    var key = usable(dsaKeys, request.keyId());
    var mu = request.message().asByteArray();
    if (request.messageType() != MessageType.EXTERNAL_MU
        || request.signingAlgorithm() != SigningAlgorithmSpec.ML_DSA_SHAKE_256
        || mu.length != 64) {
      throw new IllegalArgumentException("only a 64-byte EXTERNAL_MU with ML_DSA_SHAKE_256");
    }
    var signer = new MLDSASigner();
    signer.init(true, new ParametersWithRandom(key, RANDOM));
    byte[] signature;
    try {
      signature = signer.generateMuSignature(mu);
    } catch (CryptoException e) {
      throw new IllegalStateException(e);
    }
    return SignResponse.builder()
        .keyId(reportedKeyIds.getOrDefault(request.keyId(), request.keyId()))
        .signature(SdkBytes.fromByteArray(signature))
        .signingAlgorithm(SigningAlgorithmSpec.ML_DSA_SHAKE_256)
        .build();
  }

  /** The key of an asymmetric kind, or the error KMS gives for a missing or disabled one. */
  private <T> T usable(Map<String, T> keys, String keyId) {
    throwScripted(keyId);
    var key = keys.get(keyId);
    if (key == null) {
      throw NotFoundException.builder().message("key not found").build();
    }
    if (disabled.contains(keyId)) {
      throw DisabledException.builder().message("key is disabled").build();
    }
    return key;
  }

  synchronized FakeKmsClient alias(String aliasArn, String keyArn) {
    aliases.put(aliasArn, keyArn);
    return this;
  }

  synchronized FakeKmsClient disable(String arn) {
    disabled.add(arn);
    return this;
  }

  /** Every later call naming {@code keyId} throws {@code failure}. */
  synchronized FakeKmsClient fail(String keyId, SdkException failure) {
    failures.put(keyId, failure);
    return this;
  }

  /** Later responses for {@code arn} report {@code keyId} as the key used. */
  synchronized FakeKmsClient reportKeyId(String arn, String keyId) {
    reportedKeyIds.put(arn, keyId);
    return this;
  }

  synchronized FakeKmsClient heal(String keyId) {
    failures.remove(keyId);
    return this;
  }

  synchronized List<GenerateDataKeyRequest> generateRequests() {
    return List.copyOf(generateRequests);
  }

  synchronized List<DecryptRequest> decryptRequests() {
    return List.copyOf(decryptRequests);
  }

  synchronized List<DescribeKeyRequest> describeRequests() {
    return List.copyOf(describeRequests);
  }

  static String keyMaterialId(String family) {
    var hex = new StringBuilder();
    var hash = Arrays.hashCode(family.getBytes(UTF_8));
    while (hex.length() < 64) {
      hex.append(String.format("%08x", hash));
    }
    return hex.substring(0, 64);
  }

  @Override
  public synchronized GenerateDataKeyResponse generateDataKey(GenerateDataKeyRequest request) {
    generateRequests.add(request);
    var arn = request.keyId();
    var family = usableFamily(arn);
    var plaintext = new byte[request.numberOfBytes()];
    RANDOM.nextBytes(plaintext);
    var nonce = new byte[NONCE_LENGTH];
    RANDOM.nextBytes(nonce);
    var familyBytes = family.getBytes(UTF_8);
    var sealed =
        gcm(Cipher.ENCRYPT_MODE, family, nonce, plaintext, aad(request.encryptionContext()));
    var blob =
        ByteBuffer.allocate(2 + familyBytes.length + NONCE_LENGTH + sealed.length)
            .putShort((short) familyBytes.length)
            .put(familyBytes)
            .put(nonce)
            .put(sealed)
            .array();
    return GenerateDataKeyResponse.builder()
        .keyId(canonicalKeyId(arn))
        .keyMaterialId(keyMaterialId(family))
        .plaintext(SdkBytes.fromByteArray(plaintext))
        .ciphertextBlob(SdkBytes.fromByteArray(blob))
        .build();
  }

  @Override
  public synchronized DecryptResponse decrypt(DecryptRequest request) {
    decryptRequests.add(request);
    var arn = request.keyId();
    var family = usableFamily(arn);
    var blob = ByteBuffer.wrap(request.ciphertextBlob().asByteArray());
    String blobFamily;
    byte[] nonce;
    byte[] sealed;
    try {
      var familyBytes = new byte[blob.getShort()];
      blob.get(familyBytes);
      blobFamily = new String(familyBytes, UTF_8);
      // The nonce is the one Encrypt chose at random and stored in the blob.
      nonce = Arrays.copyOfRange(blob.array(), blob.position(), blob.position() + NONCE_LENGTH);
      blob.position(blob.position() + NONCE_LENGTH);
      sealed = new byte[blob.remaining()];
      blob.get(sealed);
    } catch (RuntimeException _) {
      throw invalidCiphertext();
    }
    if (!family.equals(blobFamily)) {
      throw IncorrectKeyException.builder().message("incorrect key").build();
    }
    byte[] plaintext;
    try {
      plaintext = gcm(Cipher.DECRYPT_MODE, family, nonce, sealed, aad(request.encryptionContext()));
    } catch (IllegalStateException _) {
      throw invalidCiphertext();
    }
    return DecryptResponse.builder()
        .keyId(canonicalKeyId(arn))
        .keyMaterialId(keyMaterialId(family))
        .plaintext(SdkBytes.fromByteArray(plaintext))
        .build();
  }

  private static InvalidCiphertextException invalidCiphertext() {
    return InvalidCiphertextException.builder().message("invalid ciphertext").build();
  }

  @Override
  public synchronized DescribeKeyResponse describeKey(DescribeKeyRequest request) {
    describeRequests.add(request);
    throwScripted(request.keyId());
    var target = aliases.get(request.keyId());
    if (target == null) {
      throw NotFoundException.builder().message("alias not found").build();
    }
    return DescribeKeyResponse.builder()
        .keyMetadata(KeyMetadata.builder().arn(target).keyId(target).build())
        .build();
  }

  /** The ARN the fake has on record for a known key, or the scripted replacement. */
  private String canonicalKeyId(String arn) {
    var known = families.keySet().stream().filter(arn::equals).findFirst().orElseThrow();
    return reportedKeyIds.getOrDefault(known, known);
  }

  private String usableFamily(String keyId) {
    throwScripted(keyId);
    var family = families.get(keyId);
    if (family == null) {
      throw NotFoundException.builder().message("key not found").build();
    }
    if (disabled.contains(keyId)) {
      throw DisabledException.builder().message("key is disabled").build();
    }
    return family;
  }

  private void throwScripted(String keyId) {
    var failure = failures.get(keyId);
    if (failure != null) {
      throw failure;
    }
  }

  private static byte[] aad(Map<String, String> context) {
    var text = new StringBuilder();
    new TreeMap<>(context).forEach((k, v) -> text.append(k).append('=').append(v).append('\n'));
    return text.toString().getBytes(UTF_8);
  }

  private byte[] gcm(int mode, String family, byte[] nonce, byte[] input, byte[] aad) {
    try {
      var cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(
          mode,
          new SecretKeySpec(secrets.get(family), "AES"),
          new GCMParameterSpec(TAG_BITS, nonce));
      cipher.updateAAD(aad);
      return cipher.doFinal(input);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("fake KMS cipher failure", e);
    }
  }

  @Override
  public String serviceName() {
    return SERVICE_NAME;
  }

  @Override
  public void close() {
    // Nothing to release.
  }
}
