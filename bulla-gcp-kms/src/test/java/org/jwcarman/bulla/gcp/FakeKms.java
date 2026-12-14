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

import com.google.api.core.ApiFuture;
import com.google.api.core.ApiFutures;
import com.google.api.gax.httpjson.HttpJsonStatusCode;
import com.google.api.gax.rpc.ApiCallContext;
import com.google.api.gax.rpc.ApiException;
import com.google.api.gax.rpc.ApiExceptionFactory;
import com.google.api.gax.rpc.ErrorDetails;
import com.google.api.gax.rpc.StatusCode.Code;
import com.google.api.gax.rpc.UnaryCallable;
import com.google.cloud.kms.v1.AsymmetricSignRequest;
import com.google.cloud.kms.v1.AsymmetricSignResponse;
import com.google.cloud.kms.v1.ChecksummedData;
import com.google.cloud.kms.v1.CryptoKeyVersion.CryptoKeyVersionAlgorithm;
import com.google.cloud.kms.v1.DecapsulateRequest;
import com.google.cloud.kms.v1.DecapsulateResponse;
import com.google.cloud.kms.v1.DecryptRequest;
import com.google.cloud.kms.v1.DecryptResponse;
import com.google.cloud.kms.v1.EncryptRequest;
import com.google.cloud.kms.v1.EncryptResponse;
import com.google.cloud.kms.v1.GetPublicKeyRequest;
import com.google.cloud.kms.v1.KeyManagementServiceClient;
import com.google.cloud.kms.v1.PublicKey;
import com.google.cloud.kms.v1.PublicKey.PublicKeyFormat;
import com.google.cloud.kms.v1.stub.KeyManagementServiceStub;
import com.google.protobuf.Any;
import com.google.protobuf.ByteString;
import com.google.protobuf.Int64Value;
import com.google.rpc.PreconditionFailure;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.zip.CRC32C;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.signers.SLHDSASigner;

/**
 * An in-memory Cloud KMS behind a real {@link KeyManagementServiceClient}, for tests. Each
 * symmetric crypto key has numbered versions, each with its own AES-256 secret; {@code Encrypt}
 * uses the primary version, AES-GCM-encrypts with the request's associated data as AAD and puts the
 * version number in the ciphertext, so {@code Decrypt} after a rotation, with another associated
 * data or with a damaged ciphertext behaves like Cloud KMS. ML-KEM key versions decapsulate with
 * the JDK; ML-DSA key versions sign a {@code digest.external_mu} with Bouncy Castle (the JDK has no
 * external-mu signing) and report their algorithm through {@code GetPublicKey}. Any call naming a
 * resource can be scripted to fail with a status code, a response to report another name
 * (Decapsulate names none, as in Cloud KMS), and any response kind to be replaced outright.
 * Requests are recorded. Thread-safe.
 */
final class FakeKms extends KeyManagementServiceStub {

  private static final SecureRandom RANDOM = new SecureRandom();
  private static final int NONCE_LENGTH = 12;
  private static final int TAG_BITS = 128;

  private final Map<String, List<byte[]>> symmetric = new HashMap<>();
  private final Map<String, KeyPair> kemKeys = new HashMap<>();
  private final Map<String, MLDSAPrivateKeyParameters> dsaKeys = new HashMap<>();
  private final Map<String, SLHDSAPrivateKeyParameters> slhKeys = new HashMap<>();
  private final Map<String, CryptoKeyVersionAlgorithm> dsaAlgorithms = new HashMap<>();
  private final Map<String, Code> failures = new HashMap<>();
  private final Set<String> disabled = new HashSet<>();
  private final Map<String, String> reportedNames = new HashMap<>();
  private final Map<Class<?>, Object> replies = new HashMap<>();
  private final List<Object> requests = new ArrayList<>();
  private boolean shutdown;

  /** A client over this fake. */
  KeyManagementServiceClient client() {
    return KeyManagementServiceClient.create(this);
  }

  /** Adds a symmetric crypto key with one version. */
  synchronized FakeKms key(String name) {
    symmetric.put(name, new ArrayList<>());
    return rotate(name);
  }

  /** Adds a new primary version to a symmetric crypto key. */
  synchronized FakeKms rotate(String name) {
    var secret = new byte[32];
    RANDOM.nextBytes(secret);
    symmetric.get(name).add(secret);
    return this;
  }

  /** Adds an ML-KEM key version holding a JDK key pair. */
  synchronized FakeKms mlKem(String version, KeyPair pair) {
    kemKeys.put(version, pair);
    return this;
  }

  /** Adds an ML-DSA key version holding a Bouncy Castle private key. */
  synchronized FakeKms mlDsa(
      String version, MLDSAPrivateKeyParameters key, CryptoKeyVersionAlgorithm algorithm) {
    dsaKeys.put(version, key);
    dsaAlgorithms.put(version, algorithm);
    return this;
  }

  /** Adds an SLH-DSA key version holding a Bouncy Castle private key; it signs pure, on data. */
  synchronized FakeKms slhDsa(
      String version, SLHDSAPrivateKeyParameters key, CryptoKeyVersionAlgorithm algorithm) {
    slhKeys.put(version, key);
    dsaAlgorithms.put(version, algorithm);
    return this;
  }

  /** Every later call naming {@code name} fails with {@code code}. */
  synchronized FakeKms fail(String name, Code code) {
    failures.put(name, code);
    return this;
  }

  /** Later responses for {@code name} report {@code reported} as the resource used. */
  synchronized FakeKms reportName(String name, String reported) {
    reportedNames.put(name, reported);
    return this;
  }

  /** Every later call of the response's kind returns {@code response} as is. */
  synchronized FakeKms reply(Object response) {
    replies.put(response.getClass(), response);
    return this;
  }

  /** The recorded requests of one kind. */
  synchronized <T> List<T> requests(Class<T> type) {
    return requests.stream().filter(type::isInstance).map(type::cast).toList();
  }

  /**
   * Every later call naming {@code name} fails as Cloud KMS fails for a disabled key version over
   * HTTP/JSON: HTTP 400, so {@code INVALID_ARGUMENT}, with a {@code PreconditionFailure} detail.
   */
  synchronized FakeKms disable(String name) {
    disabled.add(name);
    return this;
  }

  static ApiException disabled(String name) {
    var detail =
        PreconditionFailure.newBuilder()
            .addViolations(
                PreconditionFailure.Violation.newBuilder()
                    .setType("KEY_DISABLED")
                    .setSubject(name + "/cryptoKeyVersions/1"))
            .build();
    return ApiExceptionFactory.createException(
        name + "/cryptoKeyVersions/1 is not enabled, current state is: DISABLED.",
        null,
        HttpJsonStatusCode.of(Code.INVALID_ARGUMENT),
        false,
        ErrorDetails.builder().setRawErrorMessages(List.of(Any.pack(detail))).build());
  }

  static ApiException error(Code code) {
    return ApiExceptionFactory.createException(
        "fake " + code, null, HttpJsonStatusCode.of(code), false);
  }

  @Override
  public UnaryCallable<EncryptRequest, EncryptResponse> encryptCallable() {
    return callable(EncryptResponse.class, EncryptRequest::getName, this::encrypt);
  }

  @Override
  public UnaryCallable<DecryptRequest, DecryptResponse> decryptCallable() {
    return callable(DecryptResponse.class, DecryptRequest::getName, this::decrypt);
  }

  @Override
  public UnaryCallable<DecapsulateRequest, DecapsulateResponse> decapsulateCallable() {
    return callable(DecapsulateResponse.class, DecapsulateRequest::getName, this::decapsulate);
  }

  @Override
  public UnaryCallable<AsymmetricSignRequest, AsymmetricSignResponse> asymmetricSignCallable() {
    return callable(AsymmetricSignResponse.class, AsymmetricSignRequest::getName, this::sign);
  }

  @Override
  public UnaryCallable<GetPublicKeyRequest, PublicKey> getPublicKeyCallable() {
    return callable(PublicKey.class, GetPublicKeyRequest::getName, this::publicKey);
  }

  private <Q, R> UnaryCallable<Q, R> callable(
      Class<R> type, Function<Q, String> name, Function<Q, R> handler) {
    return new UnaryCallable<>() {
      @Override
      public ApiFuture<R> futureCall(Q request, ApiCallContext context) {
        synchronized (FakeKms.this) {
          requests.add(request);
          if (disabled.contains(name.apply(request))) {
            return ApiFutures.immediateFailedFuture(disabled(name.apply(request)));
          }
          var failure = failures.get(name.apply(request));
          if (failure != null) {
            return ApiFutures.immediateFailedFuture(error(failure));
          }
          var reply = replies.get(type);
          try {
            return ApiFutures.immediateFuture(
                reply != null ? type.cast(reply) : handler.apply(request));
          } catch (ApiException e) {
            return ApiFutures.immediateFailedFuture(e);
          }
        }
      }
    };
  }

  private String reported(String name) {
    return reportedNames.getOrDefault(name, name);
  }

  private List<byte[]> versions(String name) {
    var versions = symmetric.get(name);
    if (versions == null) {
      throw error(Code.NOT_FOUND);
    }
    return versions;
  }

  private EncryptResponse encrypt(EncryptRequest request) {
    var versions = versions(request.getName());
    int version = versions.size();
    var nonce = new byte[NONCE_LENGTH];
    RANDOM.nextBytes(nonce);
    var sealed =
        gcm(
            Cipher.ENCRYPT_MODE,
            versions.get(version - 1),
            nonce,
            request.getPlaintext().toByteArray(),
            request.getAdditionalAuthenticatedData().toByteArray());
    var ciphertext =
        ByteBuffer.allocate(4 + NONCE_LENGTH + sealed.length)
            .putInt(version)
            .put(nonce)
            .put(sealed)
            .array();
    return EncryptResponse.newBuilder()
        .setName(reported(request.getName()) + "/cryptoKeyVersions/" + version)
        .setCiphertext(ByteString.copyFrom(ciphertext))
        .setCiphertextCrc32C(Int64Value.of(crc32c(ciphertext)))
        .build();
  }

  private DecryptResponse decrypt(DecryptRequest request) {
    var versions = versions(request.getName());
    var ciphertext = ByteBuffer.wrap(request.getCiphertext().toByteArray());
    try {
      var secret = versions.get(ciphertext.getInt() - 1);
      var nonce = new byte[NONCE_LENGTH];
      ciphertext.get(nonce);
      var sealed = new byte[ciphertext.remaining()];
      ciphertext.get(sealed);
      var plaintext =
          gcm(
              Cipher.DECRYPT_MODE,
              secret,
              nonce,
              sealed,
              request.getAdditionalAuthenticatedData().toByteArray());
      return DecryptResponse.newBuilder()
          .setPlaintext(ByteString.copyFrom(plaintext))
          .setPlaintextCrc32C(Int64Value.of(crc32c(plaintext)))
          .build();
    } catch (RuntimeException _) {
      throw error(Code.INVALID_ARGUMENT);
    }
  }

  private DecapsulateResponse decapsulate(DecapsulateRequest request) {
    var pair = kemKeys.get(request.getName());
    if (pair == null) {
      throw error(Code.NOT_FOUND);
    }
    byte[] secret;
    try {
      secret =
          KEM.getInstance("ML-KEM")
              .newDecapsulator(pair.getPrivate())
              .decapsulate(request.getCiphertext().toByteArray())
              .getEncoded();
    } catch (GeneralSecurityException _) {
      throw error(Code.INVALID_ARGUMENT);
    }
    // Like Cloud KMS, the response does not name the key version.
    return DecapsulateResponse.newBuilder()
        .setSharedSecret(ByteString.copyFrom(secret))
        .setSharedSecretCrc32C(crc32c(secret))
        .build();
  }

  private AsymmetricSignResponse sign(AsymmetricSignRequest request) {
    var slh = slhKeys.get(request.getName());
    var key = dsaKeys.get(request.getName());
    if (slh == null && key == null) {
      throw error(Code.NOT_FOUND);
    }
    byte[] signature = slh == null ? muSignature(request, key) : pureSignature(request, slh);
    return AsymmetricSignResponse.newBuilder()
        .setName(reported(request.getName()))
        .setSignature(ByteString.copyFrom(signature))
        .setSignatureCrc32C(Int64Value.of(crc32c(signature)))
        .build();
  }

  /** As Cloud KMS signs with an external-mu ML-DSA key: the digest's mu, never data. */
  private static byte[] muSignature(AsymmetricSignRequest request, MLDSAPrivateKeyParameters key) {
    var mu = request.getDigest().getExternalMu().toByteArray();
    if (!request.getData().isEmpty() || mu.length != 64) {
      throw error(Code.INVALID_ARGUMENT);
    }
    var signer = new MLDSASigner();
    signer.init(true, new ParametersWithRandom(key, RANDOM));
    try {
      return signer.generateMuSignature(mu);
    } catch (CryptoException e) {
      throw new IllegalStateException(e);
    }
  }

  /** As Cloud KMS signs with a pure SLH-DSA key: the data, at most 64 KiB, never a digest. */
  private static byte[] pureSignature(
      AsymmetricSignRequest request, SLHDSAPrivateKeyParameters key) {
    var data = request.getData().toByteArray();
    if (request.hasDigest() || data.length > 65_536) {
      throw error(Code.INVALID_ARGUMENT);
    }
    var signer = new SLHDSASigner();
    signer.init(true, key);
    return signer.generateSignature(data);
  }

  private PublicKey publicKey(GetPublicKeyRequest request) {
    var slh = slhKeys.get(request.getName());
    var key = dsaKeys.get(request.getName());
    if (slh == null && key == null) {
      throw error(Code.NOT_FOUND);
    }
    if (request.getPublicKeyFormat() != PublicKeyFormat.NIST_PQC) {
      throw error(Code.INVALID_ARGUMENT);
    }
    return PublicKey.newBuilder()
        .setName(request.getName())
        .setAlgorithm(dsaAlgorithms.get(request.getName()))
        .setPublicKeyFormat(PublicKeyFormat.NIST_PQC)
        .setPublicKey(
            ChecksummedData.newBuilder()
                .setData(
                    ByteString.copyFrom(
                        slh == null
                            ? key.getPublicKeyParameters().getEncoded()
                            : slh.getPublicKey())))
        .build();
  }

  /** The CRC32C Cloud KMS puts beside a response's data. */
  static long crc32c(byte[] data) {
    var crc = new CRC32C();
    crc.update(data);
    return crc.getValue();
  }

  private static byte[] gcm(int mode, byte[] secret, byte[] nonce, byte[] input, byte[] aad) {
    try {
      var cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(mode, new SecretKeySpec(secret, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
      cipher.updateAAD(aad);
      return cipher.doFinal(input);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("fake KMS cipher failure", e);
    }
  }

  @Override
  public synchronized void close() {
    shutdown = true;
  }

  @Override
  public synchronized void shutdown() {
    shutdown = true;
  }

  @Override
  public synchronized boolean isShutdown() {
    return shutdown;
  }

  @Override
  public synchronized boolean isTerminated() {
    return isShutdown();
  }

  @Override
  public synchronized void shutdownNow() {
    shutdown = true;
  }

  @Override
  public boolean awaitTermination(long duration, TimeUnit unit) {
    return true;
  }
}
