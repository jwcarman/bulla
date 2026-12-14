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

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Set;
import java.util.function.Function;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.spi.PrivateKeyHolder;
import org.jwcarman.bulla.spi.SignatureScheme;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.core.exception.SdkException;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.DecapsulateRequest;
import software.amazon.awssdk.services.kms.model.DecapsulateResponse;
import software.amazon.awssdk.services.kms.model.EncapsulationAlgorithmSpec;
import software.amazon.awssdk.services.kms.model.MessageType;
import software.amazon.awssdk.services.kms.model.SignRequest;
import software.amazon.awssdk.services.kms.model.SignResponse;
import software.amazon.awssdk.services.kms.model.SigningAlgorithmSpec;

/**
 * Holds ML-KEM and ML-DSA private keys in AWS KMS, for core's own {@code ML-KEM-*} keys and {@code
 * ML-DSA-*} signers: the algorithm ids, slots and signatures are exactly core's, and only the
 * private-key operation runs in KMS. A {@code private-key-ref} it {@link #holds} is a KMS key ARN
 * ({@code arn:aws:kms:<region>:<account>:key/<id>}), never an alias, which could be retargeted.
 *
 * <p><b>ML-KEM.</b> The key's spec is {@code ML_KEM_768} or {@code ML_KEM_1024} with key usage
 * {@code ENCAPSULATE_DECAPSULATE}. Opening calls {@code Decapsulate(KeyId,
 * SharedSecretCiphertextBlob = kemct, EncapsulationAlgorithm = ML_KEM)}; the 32-byte {@code
 * SharedSecret} goes into core's usual KWK derivation. The response's {@code KeyId} must be the ARN
 * and the secret 32 bytes, else the generic open failure. Writers seal with the public key alone
 * and need no AWS access.
 *
 * <p><b>ML-DSA.</b> The key's spec is {@code ML_DSA_44}, {@code ML_DSA_65} or {@code ML_DSA_87}
 * with key usage {@code SIGN_VERIFY}. Signing calls {@code Sign(KeyId, SigningAlgorithm =
 * ML_DSA_SHAKE_256, MessageType = EXTERNAL_MU, Message = μ)}, where μ is computed here as FIPS 204
 * section 6.2 defines it for pure ML-DSA with the empty context: {@code μ = SHAKE256(tr ‖ 0x00 ‖
 * 0x00 ‖ M, 64)} with {@code tr = SHAKE256(publicKey, 64)}. AWS documents the result as the same
 * signature a {@code RAW} request on {@code M} gives; {@code EXTERNAL_MU} is used always because
 * {@code RAW} takes at most 4096 bytes, and Bulla's signature input can be longer (the context
 * alone may be 4096 bytes). The response's {@code KeyId} must be the ARN, else {@link
 * KeyUnusableException}. Verifiers use the public key locally and need no AWS access.
 *
 * <p>Errors map per {@link AwsErrors}: {@code Decapsulate} as an open, {@code Sign} as a seal.
 * Clients are handled as by {@link AwsKmsKeyWrapper}: one per Region, created on first use, and
 * those from {@link #AwsKmsKeyHolder(Function)} belong to the caller. Thread-safe.
 */
public final class AwsKmsKeyHolder implements PrivateKeyHolder {

  private static final int SHARED_SECRET_LENGTH = 32;

  /** The ciphertext lengths of ML-KEM-768 and ML-KEM-1024, the only KEMs AWS KMS holds. */
  private static final Set<Integer> ML_KEM_CIPHERTEXT_LENGTHS = Set.of(1088, 1568);

  private static final String SHAKE256 = "SHAKE256-512";
  private static final byte[] PURE_EMPTY_CONTEXT = {0, 0};
  private static final Set<String> ML_DSA = Set.of("ML-DSA-44", "ML-DSA-65", "ML-DSA-87");

  private final KmsClients clients;

  /**
   * Creates a holder that builds one client per Region as {@link
   * AwsKmsKeyWrapper#AwsKmsKeyWrapper()} does. This is the constructor {@code ServiceLoader} uses.
   */
  public AwsKmsKeyHolder() {
    this(AwsKmsKeyWrapper::defaultClient);
  }

  /**
   * Creates a holder over caller-supplied clients. Register it with the builder's {@code
   * privateKeyHolder(...)}.
   *
   * @param clients builds the client for a Region; called at most once per Region. The caller owns
   *     the clients it returns and closes them; the holder never does.
   */
  public AwsKmsKeyHolder(Function<Region, KmsClient> clients) {
    this.clients = new KmsClients(clients);
  }

  /**
   * {@inheritDoc}
   *
   * <p>True for a KMS key ARN.
   */
  @Override
  public boolean holds(String ref) {
    return KmsArn.parse(ref).filter(KmsArn::isKey).isPresent();
  }

  /**
   * {@inheritDoc}
   *
   * @throws BullaConfigurationException if the ciphertext is not an ML-KEM-768 or ML-KEM-1024 one,
   *     as for a key of another algorithm, such as X-Wing, that names an AWS KMS key
   */
  @Override
  public byte[] decapsulate(String keyName, String ref, byte[] ciphertext) {
    if (!ML_KEM_CIPHERTEXT_LENGTHS.contains(ciphertext.length)) {
      throw new BullaConfigurationException(
          "AWS KMS holds only ML-KEM-768 and ML-KEM-1024 decapsulation keys");
    }
    var request =
        DecapsulateRequest.builder()
            .keyId(ref)
            .sharedSecretCiphertextBlob(SdkBytes.fromByteArray(ciphertext))
            .encapsulationAlgorithm(EncapsulationAlgorithmSpec.ML_KEM)
            .build();
    DecapsulateResponse response;
    try {
      response = clients.client(arn(ref), keyName).decapsulate(request);
    } catch (SdkException e) {
      throw AwsErrors.onOpen(keyName, e);
    }
    var secret = AwsKmsKeyWrapper.unsafeBytes(response.sharedSecret());
    if (secret.length != SHARED_SECRET_LENGTH || !ref.equals(response.keyId())) {
      Arrays.fill(secret, (byte) 0);
      throw new EnvelopeOpenException();
    }
    return secret;
  }

  /**
   * {@inheritDoc}
   *
   * @throws BullaConfigurationException if {@code alg} is not {@code ML-DSA-44}, {@code ML-DSA-65}
   *     or {@code ML-DSA-87}
   */
  @Override
  public SignatureScheme.Signer signer(
      String signerName, String ref, String alg, byte[] publicKey) {
    if (!ML_DSA.contains(alg)) {
      throw new BullaConfigurationException(
          "AWS KMS signs only with ML-DSA-44, ML-DSA-65 and ML-DSA-87");
    }
    return new KmsSigner(signerName, ref, digest(SHAKE256).digest(publicKey));
  }

  /** The digest, or a configuration error naming it if this runtime lacks it. */
  static MessageDigest digest(String alg) {
    try {
      return MessageDigest.getInstance(alg);
    } catch (NoSuchAlgorithmException _) {
      throw new BullaConfigurationException("MessageDigest " + alg + " is not available");
    }
  }

  private static KmsArn arn(String ref) {
    return KmsArn.parse(ref).orElseThrow();
  }

  /** Signs through KMS with the precomputed {@code tr}; keeps no message or signature. */
  private final class KmsSigner implements SignatureScheme.Signer {

    private final String signerName;
    private final String ref;
    private final byte[] tr;

    private KmsSigner(String signerName, String ref, byte[] tr) {
      this.signerName = signerName;
      this.ref = ref;
      this.tr = tr;
    }

    @Override
    public byte[] sign(byte[] message) {
      var shake = digest(SHAKE256);
      shake.update(tr);
      shake.update(PURE_EMPTY_CONTEXT);
      shake.update(message);
      var request =
          SignRequest.builder()
              .keyId(ref)
              .message(SdkBytes.fromByteArray(shake.digest()))
              .messageType(MessageType.EXTERNAL_MU)
              .signingAlgorithm(SigningAlgorithmSpec.ML_DSA_SHAKE_256)
              .build();
      SignResponse response;
      try {
        response = clients.client(arn(ref), signerName).sign(request);
      } catch (SdkException e) {
        throw AwsErrors.onSeal(signerName, e);
      }
      if (response.signature() == null || !ref.equals(response.keyId())) {
        throw new KeyUnusableException(signerName, null);
      }
      return response.signature().asByteArray();
    }

    @Override
    public String toString() {
      return "Signer[AWS KMS]";
    }
  }
}
