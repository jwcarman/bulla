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
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assumptions.assumeThat;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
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
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.spi.KeySettings;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.kms.model.GetPublicKeyRequest;

/**
 * Opt-in tests against real AWS KMS. Off unless {@code BULLA_AWS_LIVE=true}. Credentials come from
 * the SDK's default chain (environment, {@code AWS_PROFILE}, SSO, instance role).
 *
 * <ul>
 *   <li>{@code BULLA_AWS_KEY_ARN}: a symmetric encryption key ARN (required). Use the primary of a
 *       multi-Region key to also run the equivalents test.
 *   <li>{@code BULLA_AWS_REPLICA_ARN}: the ARN of a replica of that multi-Region key in another
 *       Region (optional; the equivalents test is skipped without it).
 *   <li>{@code BULLA_AWS_MLKEM_ARN}: an {@code ML_KEM_768} key with key usage {@code
 *       ENCAPSULATE_DECAPSULATE} (optional; the {@code ml_kem} tests are skipped without it). Needs
 *       {@code kms:GetPublicKey} and {@code kms:Decapsulate}.
 *   <li>{@code BULLA_AWS_MLDSA_ARN}: an {@code ML_DSA_65} key with key usage {@code SIGN_VERIFY}
 *       (optional; the {@code ml_dsa} tests are skipped without it). Needs {@code kms:GetPublicKey}
 *       and {@code kms:Sign}.
 * </ul>
 *
 * <p>Run: {@code BULLA_AWS_LIVE=true BULLA_AWS_KEY_ARN=... BULLA_AWS_REPLICA_ARN=... ./mvnw -B -pl
 * bulla-aws-kms -am test -Dtest=AwsKmsLiveTest -Dsurefire.failIfNoSpecifiedTests=false}. To run
 * only the post-quantum tests, set the two ML ARNs and use {@code -Dtest='AwsKmsLiveTest#ml_*'}.
 */
@EnabledIfEnvironmentVariable(named = "BULLA_AWS_LIVE", matches = "true")
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class AwsKmsLiveTest {

  private static final String ALG = "AWS-KMS-AES-256-GCM-SHA256";
  private static final Context CTX = Context.of("table", "live-test", "id", "1");
  private static final byte[] PLAINTEXT = "bulla live test".getBytes(UTF_8);
  private static final int SPKI_PREFIX = 22;

  private static String env(String name) {
    var value = System.getenv(name);
    assertThat(value).as(name + " must be set for the live tests").isNotBlank();
    return value;
  }

  private static KeyConfig config(String name, String kid, List<String> equivalents) {
    return new KeyConfig(
        name, ALG, kid, KeyState.ACTIVE, Optional.empty(), equivalents, KeySettings.of(Map.of()));
  }

  private static Bulla bulla(KeyConfig key) {
    return Bulla.builder().key(key).build();
  }

  @ParameterizedTest
  @ValueSource(strings = {ALG, "AWS-KMS-AES-256-GCM-SHA384"})
  void seal_open_round_trip_against_real_kms(String alg) {
    var key =
        new KeyConfig(
            "live",
            alg,
            env("BULLA_AWS_KEY_ARN"),
            KeyState.ACTIVE,
            Optional.empty(),
            List.of(),
            KeySettings.of(Map.of()));
    var bulla = bulla(key);
    var envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT);

    assertThat(bulla.opener(Kind.raw()).open(CTX, envelope).value()).isEqualTo(PLAINTEXT);
  }

  @Test
  void multi_region_equivalent_opens() {
    var primary = env("BULLA_AWS_KEY_ARN");
    var replica = System.getenv("BULLA_AWS_REPLICA_ARN");
    assumeThat(replica).as("BULLA_AWS_REPLICA_ARN").isNotBlank();
    var writer = bulla(config("primary", primary, List.of()));
    var envelope = writer.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
    var reader = bulla(config("replica", replica, List.of(primary)));

    assertThat(reader.opener(Kind.raw()).open(CTX, Envelope.fromBytes(envelope)).value())
        .isEqualTo(PLAINTEXT);
  }

  @Test
  void key_material_id_reported() {
    var bulla = bulla(config("live", env("BULLA_AWS_KEY_ARN"), List.of()));
    var envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT);
    var opened = bulla.opener(Kind.raw()).open(CTX, envelope);

    assertThat(opened.openedBy().keyVersion())
        .hasValueSatisfying(id -> assertThat(id).matches("[a-f0-9]{64}"));
  }

  /**
   * The key's public key as {@code GetPublicKey} returns it: an X.509 SubjectPublicKeyInfo, which
   * for every ML-KEM and ML-DSA parameter set is a 22-byte prefix and then the raw FIPS 203 or 204
   * key. Checked here by importing it with the JDK.
   */
  private static byte[] spki(String arn, String jcaAlg, int rawLength)
      throws GeneralSecurityException {
    var region = Region.of(arn.split(":")[3]);
    byte[] spki;
    try (var client = AwsKmsKeyWrapper.defaultClient(region)) {
      spki =
          client
              .getPublicKey(GetPublicKeyRequest.builder().keyId(arn).build())
              .publicKey()
              .asByteArray();
    }
    var imported = KeyFactory.getInstance(jcaAlg).generatePublic(new X509EncodedKeySpec(spki));
    assertThat(imported.getEncoded()).isEqualTo(spki);
    assertThat(spki).hasSize(SPKI_PREFIX + rawLength);
    return spki;
  }

  /** Bulla's encoding: the raw key after the SPKI prefix. */
  private static byte[] raw(byte[] spki) {
    return Arrays.copyOfRange(spki, SPKI_PREFIX, spki.length);
  }

  private static String requiredArn(String name) {
    var arn = System.getenv(name);
    assumeThat(arn).as(name).isNotBlank();
    return arn;
  }

  @Test
  void ml_kem_held_in_kms_opens_what_its_public_key_sealed_without_aws()
      throws GeneralSecurityException {
    var arn = requiredArn("BULLA_AWS_MLKEM_ARN");
    var publicKey = Base64.getEncoder().encodeToString(raw(spki(arn, "ML-KEM-768", 1184)));
    var writer =
        bulla(
            KeyConfig.mlKemWriterOnly("kem", KeyAlgs.ML_KEM_768, "kem-live", publicKey)
                .withSignatures(SignaturePolicy.OPTIONAL));
    var envelope = writer.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
    // The holder is found with ServiceLoader; startup decapsulates once to check the pair.
    var reader =
        bulla(
            KeyConfig.mlKemHeld("kem", KeyAlgs.ML_KEM_768, "kem-live", publicKey, arn)
                .withSignatures(SignaturePolicy.OPTIONAL));

    assertThat(reader.opener(Kind.raw()).open(CTX, Envelope.fromBytes(envelope)).value())
        .isEqualTo(PLAINTEXT);
  }

  @Test
  void ml_dsa_held_in_kms_signs_what_the_jdk_verifies() throws GeneralSecurityException {
    var arn = requiredArn("BULLA_AWS_MLDSA_ARN");
    var spki = spki(arn, "ML-DSA-65", 1952);
    var message = new byte[5000];
    new SecureRandom().nextBytes(message);

    var signature = new AwsKmsKeyHolder().signer("live", arn, "ML-DSA-65", raw(spki)).sign(message);

    var verifier = Signature.getInstance("ML-DSA-65");
    verifier.initVerify(
        KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(spki)));
    verifier.update(message);
    assertThat(verifier.verify(signature)).isTrue();
  }

  @Test
  void ml_dsa_held_in_kms_signs_envelopes_a_public_key_verifies() throws GeneralSecurityException {
    var arn = requiredArn("BULLA_AWS_MLDSA_ARN");
    var raw = raw(spki(arn, "ML-DSA-65", 1952));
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
                        "kms-sid", "ML-DSA-65", raw, Optional.empty(), Optional.of(arn))))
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
}
