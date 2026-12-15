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

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.assertj.core.api.Assumptions.assumeThat;

import com.google.api.gax.rpc.ApiException;
import com.google.cloud.kms.v1.GetPublicKeyRequest;
import com.google.cloud.kms.v1.KeyManagementServiceClient;
import com.google.cloud.kms.v1.KeyManagementServiceSettings;
import com.google.cloud.kms.v1.PublicKey.PublicKeyFormat;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.SLHDSASigner;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.bouncycastle.XWingKeyWrapper;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.error.KeyUnusableException;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;

/**
 * Opt-in tests against real Cloud KMS. Off unless {@code BULLA_GCP_LIVE=true}. Credentials are
 * Application Default Credentials ({@code gcloud auth application-default login}, {@code
 * GOOGLE_APPLICATION_CREDENTIALS}, or the attached service account).
 *
 * <ul>
 *   <li>{@code BULLA_GCP_SYMMETRIC_KEY}: an {@code ENCRYPT_DECRYPT} crypto key's resource name
 *       (required). Needs {@code roles/cloudkms.cryptoKeyEncrypterDecrypter}.
 *   <li>{@code BULLA_GCP_MLKEM_KEY_VERSION}: a {@code KEY_ENCAPSULATION} key version, algorithm
 *       {@code ML_KEM_768} (optional; the {@code ml_kem} test is skipped without it). Needs {@code
 *       roles/cloudkms.decapsulator}, which includes reading the public key.
 *   <li>{@code BULLA_GCP_MLDSA_MU_KEY_VERSION}: an {@code ASYMMETRIC_SIGN} key version, algorithm
 *       {@code PQ_SIGN_ML_DSA_65_EXTERNAL_MU} (optional; the {@code ml_dsa} tests are skipped
 *       without it). Needs {@code roles/cloudkms.signerVerifier}.
 *   <li>{@code BULLA_GCP_DISABLED_KEY}: an {@code ENCRYPT_DECRYPT} crypto key whose primary version
 *       is disabled (optional). Needs {@code roles/cloudkms.cryptoKeyEncrypter}.
 *   <li>{@code BULLA_GCP_XWING_KEY_VERSION}: a {@code KEY_ENCAPSULATION} key version, algorithm
 *       {@code KEM_XWING} (optional; the {@code x_wing} test is skipped without it). Needs {@code
 *       roles/cloudkms.decapsulator}.
 *   <li>{@code BULLA_GCP_SLHDSA_KEY_VERSION}: an {@code ASYMMETRIC_SIGN} key version, algorithm
 *       {@code PQ_SIGN_SLH_DSA_SHA2_128S} (optional; the {@code slh_dsa} tests are skipped without
 *       it). Needs {@code roles/cloudkms.signerVerifier}.
 * </ul>
 *
 * <p>Run: {@code BULLA_GCP_LIVE=true BULLA_GCP_SYMMETRIC_KEY=... BULLA_GCP_MLKEM_KEY_VERSION=...
 * BULLA_GCP_MLDSA_MU_KEY_VERSION=... BULLA_GCP_XWING_KEY_VERSION=...
 * BULLA_GCP_SLHDSA_KEY_VERSION=... ./mvnw -B -pl bulla-gcp-kms -am test -Dtest=GcpKmsLiveTest
 * -Dsurefire.failIfNoSpecifiedTests=false}.
 */
@EnabledIfEnvironmentVariable(named = "BULLA_GCP_LIVE", matches = "true")
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class GcpKmsLiveTest {

  private static final String ALG = "GCP-KMS-AES-256-GCM-SHA256";
  private static final String SLH_DSA = "SLH-DSA-SHA2-128s";
  private static final Context CTX = Context.of("table", "live-test", "id", "1");
  private static final byte[] PLAINTEXT = "bulla live test".getBytes(UTF_8);

  private static String env(String name) {
    var value = System.getenv(name);
    assertThat(value).as(name + " must be set for the live tests").isNotBlank();
    return value;
  }

  private static String optionalEnv(String name) {
    var value = System.getenv(name);
    assumeThat(value).as(name).isNotBlank();
    return value;
  }

  /**
   * The key version's public key as {@code GetPublicKey} returns it in the {@code NIST_PQC} format:
   * the raw FIPS 203 or 204 key, which is Bulla's {@code public-key} encoding as is.
   */
  private static byte[] rawPublicKey(String version, int length) throws IOException {
    return rawPublicKey(version, PublicKeyFormat.NIST_PQC, length);
  }

  private static byte[] rawPublicKey(String version, PublicKeyFormat format, int length)
      throws IOException {
    byte[] raw;
    try (var client =
        KeyManagementServiceClient.create(
            KeyManagementServiceSettings.newHttpJsonBuilder().build())) {
      raw =
          client
              .getPublicKey(
                  GetPublicKeyRequest.newBuilder()
                      .setName(version)
                      .setPublicKeyFormat(format)
                      .build())
              .getPublicKey()
              .getData()
              .toByteArray();
    }
    assertThat(raw).hasSize(length);
    return raw;
  }

  /** The JDK's X.509 encoding of a raw ML-DSA-65 key: its fixed 22-byte prefix, then the key. */
  private static PublicKey jdkKey(byte[] raw) throws GeneralSecurityException {
    var sample = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair().getPublic();
    var prefix = Arrays.copyOf(sample.getEncoded(), sample.getEncoded().length - raw.length);
    var spki = Arrays.copyOf(prefix, prefix.length + raw.length);
    System.arraycopy(raw, 0, spki, prefix.length, raw.length);
    return KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(spki));
  }

  @ParameterizedTest
  @ValueSource(strings = {ALG, "GCP-KMS-AES-256-GCM-SHA384"})
  void seal_open_round_trip_against_real_kms(String alg) {
    var key =
        new KeyConfig(
            "live",
            alg,
            env("BULLA_GCP_SYMMETRIC_KEY"),
            KeyState.ACTIVE,
            Optional.empty(),
            List.of(),
            KeySettings.of(Map.of()));
    var bulla = Bulla.builder().key(key).build();
    var envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();

    assertThat(bulla.opener(Kind.raw()).open(CTX, Envelope.fromBytes(envelope)).value())
        .isEqualTo(PLAINTEXT);
  }

  @Test
  void real_kms_refuses_another_binding_hash_generically() {
    var wrapper = new GcpKmsKeyWrapper.Sha256();
    var ref = new KeyRef("live", ALG, env("BULLA_GCP_SYMMETRIC_KEY"), KeySettings.of(Map.of()));
    var fields = wrapper.newKwk(ref, bind(1)).fields();
    var other = bind(2);

    assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, other))
        .isExactlyInstanceOf(RefusedException.class)
        .hasNoCause();
  }

  /**
   * A disabled key version can't seal, and the refusal Cloud KMS sends for it (HTTP 400, with a
   * {@code PreconditionFailure}) is what {@link GcpErrors#onOpen} reads as the key's state. Opening
   * a real envelope needs one sealed before the version was disabled, which this test can't make.
   */
  @Test
  void a_disabled_key_version_is_key_unusable() {
    var wrapper = new GcpKmsKeyWrapper.Sha256();
    var ref =
        new KeyRef("live", ALG, optionalEnv("BULLA_GCP_DISABLED_KEY"), KeySettings.of(Map.of()));
    var bind = bind(1);

    var refusal = catchThrowableOfType(KeyUnusableException.class, () -> wrapper.newKwk(ref, bind));

    assertThat(refusal).hasCauseInstanceOf(ApiException.class);
    assertThat(GcpErrors.onOpen("live", (ApiException) refusal.getCause()))
        .isExactlyInstanceOf(KeyUnusableException.class);
  }

  private static BindHash bind(int fill) {
    var bytes = new byte[32];
    Arrays.fill(bytes, (byte) fill);
    return BindHash.of(bytes);
  }

  @Test
  void ml_kem_held_in_kms_opens_what_its_public_key_sealed_without_gcp() throws IOException {
    var version = optionalEnv("BULLA_GCP_MLKEM_KEY_VERSION");
    var publicKey = Base64.getEncoder().encodeToString(rawPublicKey(version, 1184));
    var writer =
        Bulla.builder()
            .key(
                KeyConfig.mlKemWriterOnly("kem", KeyAlgs.ML_KEM_768, "kem-live", publicKey)
                    .withSignatures(SignaturePolicy.OPTIONAL))
            .build();
    var envelope = writer.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
    // The holder is found with ServiceLoader; startup decapsulates once to check the pair.
    var reader =
        Bulla.builder()
            .key(
                KeyConfig.mlKemHeld("kem", KeyAlgs.ML_KEM_768, "kem-live", publicKey, version)
                    .withSignatures(SignaturePolicy.OPTIONAL))
            .build();

    assertThat(reader.opener(Kind.raw()).open(CTX, Envelope.fromBytes(envelope)).value())
        .isEqualTo(PLAINTEXT);
  }

  /**
   * The {@code XWING_RAW_BYTES} public key is the 1216-byte X-Wing encapsulation key, Bulla's
   * {@code public-key} encoding; Bouncy Castle seals to it and Cloud KMS decapsulates.
   */
  @Test
  void x_wing_held_in_kms_opens_what_its_public_key_sealed_without_gcp() throws IOException {
    var version = optionalEnv("BULLA_GCP_XWING_KEY_VERSION");
    var publicKey =
        Base64.getEncoder()
            .encodeToString(rawPublicKey(version, PublicKeyFormat.XWING_RAW_BYTES, 1216));
    var writer =
        Bulla.builder()
            .key(xWing(Map.of("public-key", publicKey)).withSignatures(SignaturePolicy.OPTIONAL))
            .build();
    var envelope = writer.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
    // The holder is found with ServiceLoader; startup decapsulates once to check the pair.
    var reader =
        Bulla.builder()
            .key(
                xWing(Map.of("public-key", publicKey, "private-key-ref", version))
                    .withSignatures(SignaturePolicy.OPTIONAL))
            .build();

    assertThat(reader.opener(Kind.raw()).open(CTX, Envelope.fromBytes(envelope)).value())
        .isEqualTo(PLAINTEXT);
  }

  private static KeyConfig xWing(Map<String, String> settings) {
    return new KeyConfig(
        "xwing",
        XWingKeyWrapper.ALG_ID,
        "xwing-live",
        KeyState.ACTIVE,
        Optional.empty(),
        List.of(),
        KeySettings.of(settings));
  }

  @Test
  void ml_dsa_held_in_kms_signs_what_the_jdk_verifies()
      throws IOException, GeneralSecurityException {
    var version = optionalEnv("BULLA_GCP_MLDSA_MU_KEY_VERSION");
    var raw = rawPublicKey(version, 1952);
    var message = new byte[5000];
    new SecureRandom().nextBytes(message);

    var signature = new GcpKmsKeyHolder().signer("live", version, "ML-DSA-65", raw).sign(message);

    var verifier = Signature.getInstance("ML-DSA-65");
    verifier.initVerify(jdkKey(raw));
    verifier.update(message);
    assertThat(verifier.verify(signature)).isTrue();
  }

  @Test
  void ml_dsa_held_in_kms_signs_envelopes_a_public_key_verifies() throws IOException {
    var version = optionalEnv("BULLA_GCP_MLDSA_MU_KEY_VERSION");
    var raw = rawPublicKey(version, 1952);
    var secret = new byte[32];
    new SecureRandom().nextBytes(secret);
    var key = KeyConfig.local("local", "local-live", Base64.getEncoder().encodeToString(secret));
    var big = Context.of("blob", "x".repeat(4000));
    var writer =
        Bulla.builder()
            .deployment("live")
            .key(key)
            .signer(
                Identity.of(
                    "kms",
                    new IdentityKey(
                        "kms-sid", "ML-DSA-65", raw, Optional.empty(), Optional.of(version))))
            .sealSigner("kms")
            .build();
    var envelope = writer.sealer(Kind.raw()).seal(big, PLAINTEXT).bytes();
    // Open-only: a verify-only signer can't seal, so a sealing reader would need a seal signer.
    var reader =
        Bulla.builder()
            .deployment("live")
            .openOnly()
            .key(key.withSignatures(SignaturePolicy.REQUIRED))
            .verifier(
                Identity.of(
                    "kms",
                    new IdentityKey(
                        "kms-sid", "ML-DSA-65", raw, Optional.empty(), Optional.empty())))
            .build();

    assertThat(reader.opener(Kind.raw()).open(big, Envelope.fromBytes(envelope)).value())
        .isEqualTo(PLAINTEXT);
  }

  /**
   * Pure SLH-DSA signs the message itself, sent as {@code data}; Cloud KMS takes up to 65,536 bytes
   * of it, so this signs the largest message it accepts.
   */
  @Test
  void slh_dsa_held_in_kms_signs_what_bouncy_castle_verifies() throws IOException {
    var version = optionalEnv("BULLA_GCP_SLHDSA_KEY_VERSION");
    var raw = rawPublicKey(version, 32);
    var message = new byte[65_536];
    new SecureRandom().nextBytes(message);

    var signature = new GcpKmsKeyHolder().signer("live", version, SLH_DSA, raw).sign(message);

    var verifier = new SLHDSASigner();
    verifier.init(false, new SLHDSAPublicKeyParameters(SLHDSAParameters.sha2_128s, raw));
    assertThat(verifier.verifySignature(message, signature)).isTrue();
  }

  @Test
  void slh_dsa_held_in_kms_signs_envelopes_a_public_key_verifies() throws IOException {
    var version = optionalEnv("BULLA_GCP_SLHDSA_KEY_VERSION");
    var raw = rawPublicKey(version, 32);
    var secret = new byte[32];
    new SecureRandom().nextBytes(secret);
    var key = KeyConfig.local("local", "local-live", Base64.getEncoder().encodeToString(secret));
    var writer =
        Bulla.builder()
            .deployment("live")
            .key(key)
            .signer(
                Identity.of(
                    "kms",
                    new IdentityKey(
                        "kms-sid", SLH_DSA, raw, Optional.empty(), Optional.of(version))))
            .sealSigner("kms")
            .build();
    var envelope = writer.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
    var reader =
        Bulla.builder()
            .deployment("live")
            .openOnly()
            .key(key.withSignatures(SignaturePolicy.REQUIRED))
            .verifier(
                Identity.of(
                    "kms",
                    new IdentityKey("kms-sid", SLH_DSA, raw, Optional.empty(), Optional.empty())))
            .build();

    assertThat(reader.opener(Kind.raw()).open(CTX, Envelope.fromBytes(envelope)).value())
        .isEqualTo(PLAINTEXT);
  }
}
