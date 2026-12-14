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
import com.google.cloud.kms.v1.AsymmetricSignRequest;
import com.google.cloud.kms.v1.AsymmetricSignResponse;
import com.google.cloud.kms.v1.CryptoKeyVersion.CryptoKeyVersionAlgorithm;
import com.google.cloud.kms.v1.DecapsulateRequest;
import com.google.cloud.kms.v1.DecapsulateResponse;
import com.google.cloud.kms.v1.Digest;
import com.google.cloud.kms.v1.GetPublicKeyRequest;
import com.google.cloud.kms.v1.KeyManagementServiceClient;
import com.google.cloud.kms.v1.PublicKey;
import com.google.cloud.kms.v1.PublicKey.PublicKeyFormat;
import com.google.protobuf.ByteString;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.spi.PrivateKeyHolder;
import org.jwcarman.bulla.spi.SignatureScheme;

/**
 * Holds ML-KEM, X-Wing, ML-DSA and SLH-DSA private keys in Cloud KMS, for core's own {@code
 * ML-KEM-*} keys and {@code ML-DSA-*} signers and for X-Wing keys and {@code SLH-DSA-SHA2-128s}
 * signers: the algorithm ids, slots and signatures are exactly their wrappers' and schemes', and
 * only the private-key operation runs in Cloud KMS. A {@code private-key-ref} it {@link #holds} is
 * a crypto key version's full resource name, {@code
 * projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>/cryptoKeyVersions/<n>}:
 * Cloud KMS names a version for every asymmetric operation.
 *
 * <p><b>ML-KEM.</b> The key's purpose is {@code KEY_ENCAPSULATION} and its algorithm {@code
 * ML_KEM_768} or {@code ML_KEM_1024}. Opening calls {@code Decapsulate(name = ref, ciphertext =
 * kemct)}; the 32-byte shared secret goes into core's usual KWK derivation. The secret must be 32
 * bytes, else the generic open failure. (Cloud KMS does not name the key version in a {@code
 * Decapsulate} response.) Writers seal with the public key alone ({@code GetPublicKey} with format
 * {@code NIST_PQC} gives the raw FIPS 203 key, the {@code public-key} setting as is) and need no
 * Google Cloud access.
 *
 * <p><b>X-Wing.</b> A {@code KEY_ENCAPSULATION} key with algorithm {@code KEM_XWING} holds the key
 * of {@code bulla-bouncycastle}'s {@code X-WING-DRAFT-11-SHA256}, the same draft-11 X-Wing. Opening
 * calls {@code Decapsulate} as for ML-KEM, with the 1120-byte X-Wing ciphertext. The public key, in
 * {@code GetPublicKey}'s {@code XWING_RAW_BYTES} format, is the 1216-byte {@code public-key}
 * setting as is.
 *
 * <p><b>ML-DSA.</b> The key's purpose is {@code ASYMMETRIC_SIGN} and its algorithm {@code
 * PQ_SIGN_ML_DSA_44_EXTERNAL_MU}, {@code PQ_SIGN_ML_DSA_65_EXTERNAL_MU} or {@code
 * PQ_SIGN_ML_DSA_87_EXTERNAL_MU}. Signing calls {@code AsymmetricSign(name = ref,
 * digest.external_mu = μ)}, where μ is computed here as FIPS 204 section 6.2 defines it for pure
 * ML-DSA with the empty context: {@code μ = SHAKE256(tr ‖ 0x00 ‖ 0x00 ‖ M, 64)} with {@code tr =
 * SHAKE256(publicKey, 64)}. The signature is the pure ML-DSA signature of {@code M}, so verifiers
 * use the public key locally and need no Google Cloud access. External μ keeps the request at 64
 * bytes whatever the size of Bulla's signature input. A key's algorithm is fixed when it is
 * created, so {@link #signer} reads it with {@code GetPublicKey} and refuses any other, a pure
 * {@code PQ_SIGN_ML_DSA_65} key included, naming the algorithm needed. The response's {@code name}
 * must be the ref and the signature non-empty, else {@link KeyUnusableException}.
 *
 * <p><b>SLH-DSA.</b> An {@code ASYMMETRIC_SIGN} key with algorithm {@code
 * PQ_SIGN_SLH_DSA_SHA2_128S} (pure SLH-DSA) holds the key of {@code bulla-bouncycastle}'s {@code
 * SLH-DSA-SHA2-128s} signer. Pure SLH-DSA signs the message itself, so signing calls {@code
 * AsymmetricSign(name = ref, data = M)}, with the same response checks. The signature is pure
 * SLH-DSA with the empty context, which Bouncy Castle verifies with the public key ({@code
 * GetPublicKey}'s {@code NIST_PQC} format, the raw 32-byte FIPS 205 key). Cloud KMS takes at most
 * 65,536 bytes of {@code data} (verified 2026-12-14: more is {@code INVALID_ARGUMENT}, so {@link
 * KeyUnusableException}); Bulla's signature input is about 1 KB plus the encoded context, so only a
 * context of more than about 64 KB is too long. Other SLH-DSA parameter sets, and the pre-hash
 * {@code PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256}, are refused.
 *
 * <p>Where a response carries a CRC32C of its secret or signature, a mismatch (damage in transit)
 * is {@link KeyServiceUnavailableException}.
 *
 * <p>Errors map per {@link GcpErrors}: {@code Decapsulate} as an open, {@code AsymmetricSign} and
 * {@code GetPublicKey} as a seal. The client is handled as by {@link GcpKmsKeyWrapper}.
 * Thread-safe.
 */
public final class GcpKmsKeyHolder implements PrivateKeyHolder {

  private static final Pattern VERSION =
      Pattern.compile(
          GcpKmsKeyWrapper.CRYPTO_KEY.pattern() + GcpKmsKeyWrapper.VERSIONS + "[1-9]\\d{0,18}");

  private static final int SHARED_SECRET_LENGTH = 32;
  private static final String SHAKE256 = "SHAKE256-512";
  private static final byte[] PURE_EMPTY_CONTEXT = {0, 0};
  private static final String SLH_DSA = "SLH-DSA-SHA2-128s";
  private static final Map<String, CryptoKeyVersionAlgorithm> ALGORITHMS =
      Map.of(
          "ML-DSA-44",
          CryptoKeyVersionAlgorithm.PQ_SIGN_ML_DSA_44_EXTERNAL_MU,
          "ML-DSA-65",
          CryptoKeyVersionAlgorithm.PQ_SIGN_ML_DSA_65_EXTERNAL_MU,
          "ML-DSA-87",
          CryptoKeyVersionAlgorithm.PQ_SIGN_ML_DSA_87_EXTERNAL_MU,
          SLH_DSA,
          CryptoKeyVersionAlgorithm.PQ_SIGN_SLH_DSA_SHA2_128S);

  private final KmsClient client;

  /**
   * Creates a holder that creates its client on first use, as {@link
   * GcpKmsKeyWrapper.Sha256#Sha256()} does. This is the constructor {@code ServiceLoader} uses.
   */
  public GcpKmsKeyHolder() {
    this(KeyManagementServiceClient::create);
  }

  /**
   * Creates a holder over a caller-supplied client. Register it with the builder's {@code
   * privateKeyHolder(...)}.
   *
   * @param client the client; the caller owns it and closes it, the holder never does
   */
  public GcpKmsKeyHolder(KeyManagementServiceClient client) {
    Objects.requireNonNull(client, "client");
    this(_ -> client);
  }

  GcpKmsKeyHolder(KmsClient.Factory factory) {
    this.client = new KmsClient(factory);
  }

  /**
   * {@inheritDoc}
   *
   * <p>True for a crypto key version's resource name.
   */
  @Override
  public boolean holds(String ref) {
    return VERSION.matcher(ref).matches();
  }

  @Override
  public byte[] decapsulate(String keyName, String ref, byte[] ciphertext) {
    var request =
        DecapsulateRequest.newBuilder()
            .setName(ref)
            .setCiphertext(ByteString.copyFrom(ciphertext))
            .build();
    DecapsulateResponse response;
    try {
      response = client.get(keyName).decapsulate(request);
    } catch (ApiException e) {
      throw GcpErrors.onOpen(keyName, e);
    }
    var secret = response.getSharedSecret().toByteArray();
    if (GcpErrors.corrupted(
        response.hasSharedSecretCrc32C(), response.getSharedSecretCrc32C(), secret)) {
      Arrays.fill(secret, (byte) 0);
      throw new KeyServiceUnavailableException(keyName, null);
    }
    if (secret.length != SHARED_SECRET_LENGTH) {
      Arrays.fill(secret, (byte) 0);
      throw new EnvelopeOpenException();
    }
    return secret;
  }

  /**
   * {@inheritDoc}
   *
   * <p>Reads the key version's algorithm with {@code GetPublicKey}.
   *
   * @throws BullaConfigurationException if {@code alg} is not {@code ML-DSA-44}, {@code ML-DSA-65},
   *     {@code ML-DSA-87} or {@code SLH-DSA-SHA2-128s}, or the key version's algorithm is not that
   *     parameter set's external-μ algorithm or, for SLH-DSA, {@code PQ_SIGN_SLH_DSA_SHA2_128S}
   * @throws KeyServiceUnavailableException if Cloud KMS could not be reached
   * @throws KeyUnusableException if Cloud KMS refused {@code GetPublicKey}
   */
  @Override
  public SignatureScheme.Signer signer(
      String signerName, String ref, String alg, byte[] publicKey) {
    var needed = ALGORITHMS.get(alg);
    if (needed == null) {
      throw new BullaConfigurationException(
          "Cloud KMS signs only with ML-DSA-44, ML-DSA-65, ML-DSA-87 and " + SLH_DSA);
    }
    var pure = SLH_DSA.equals(alg);
    var actual = publicKey(signerName, ref).getAlgorithm();
    if (actual != needed) {
      throw new BullaConfigurationException(
          "the Cloud KMS key version's algorithm is "
              + actual
              + "; "
              + alg
              + " needs "
              + needed
              + (pure ? "" : ", because Bulla signs an externally computed mu"));
    }
    return new KmsSigner(signerName, ref, pure ? null : digest(SHAKE256).digest(publicKey));
  }

  private PublicKey publicKey(String signerName, String ref) {
    var request =
        GetPublicKeyRequest.newBuilder()
            .setName(ref)
            .setPublicKeyFormat(PublicKeyFormat.NIST_PQC)
            .build();
    try {
      return client.get(signerName).getPublicKey(request);
    } catch (ApiException e) {
      throw GcpErrors.onSeal(signerName, e);
    }
  }

  /** The digest, or a configuration error naming it if this runtime lacks it. */
  static MessageDigest digest(String alg) {
    try {
      return MessageDigest.getInstance(alg);
    } catch (NoSuchAlgorithmException _) {
      throw new BullaConfigurationException("MessageDigest " + alg + " is not available");
    }
  }

  /**
   * Signs through Cloud KMS: ML-DSA with the precomputed {@code tr}, SLH-DSA ({@code tr} null) on
   * the message itself. Keeps no message or signature.
   */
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
      var request = AsymmetricSignRequest.newBuilder().setName(ref);
      if (tr == null) {
        request.setData(ByteString.copyFrom(message));
      } else {
        var shake = digest(SHAKE256);
        shake.update(tr);
        shake.update(PURE_EMPTY_CONTEXT);
        shake.update(message);
        request.setDigest(
            Digest.newBuilder().setExternalMu(ByteString.copyFrom(shake.digest())).build());
      }
      AsymmetricSignResponse response;
      try {
        response = client.get(signerName).asymmetricSign(request.build());
      } catch (ApiException e) {
        throw GcpErrors.onSeal(signerName, e);
      }
      var signature = response.getSignature().toByteArray();
      if (GcpErrors.corrupted(
          response.hasSignatureCrc32C(), response.getSignatureCrc32C().getValue(), signature)) {
        throw new KeyServiceUnavailableException(signerName, null);
      }
      if (signature.length == 0 || !ref.equals(response.getName())) {
        throw new KeyUnusableException(signerName, null);
      }
      return signature;
    }

    @Override
    public String toString() {
      return "Signer[Cloud KMS]";
    }
  }
}
