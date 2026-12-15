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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Optional;
import java.util.ServiceLoader;
import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.BullaBuilder;
import org.jwcarman.bulla.ConfigurationException;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Identity;
import org.jwcarman.bulla.IdentityKey;
import org.jwcarman.bulla.KeyAlgs;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.RefusedException;
import org.jwcarman.bulla.SignaturePolicy;
import org.jwcarman.bulla.spi.PrivateKeyHolder;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.DecapsulateRequest;
import software.amazon.awssdk.services.kms.model.DecapsulateResponse;
import software.amazon.awssdk.services.kms.model.EncapsulationAlgorithmSpec;
import software.amazon.awssdk.services.kms.model.MessageType;
import software.amazon.awssdk.services.kms.model.SignRequest;
import software.amazon.awssdk.services.kms.model.SignResponse;
import software.amazon.awssdk.services.kms.model.SigningAlgorithmSpec;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class AwsKmsKeyHolderTest {

  private static final String ACCOUNT = "111122223333";
  private static final String KEM_ARN =
      "arn:aws:kms:us-east-2:" + ACCOUNT + ":key/1111aaaa-12ab-34cd-56ef-1234567890ab";
  private static final String DSA_ARN =
      "arn:aws:kms:us-east-2:" + ACCOUNT + ":key/2222bbbb-12ab-34cd-56ef-1234567890ab";
  private static final String ALIAS = "arn:aws:kms:us-east-2:" + ACCOUNT + ":alias/bulla";
  private static final int SPKI_PREFIX = 22;
  private static final Context CTX = Context.of("table", "patients", "id", "42");
  private static final byte[] PLAINTEXT = "the record".getBytes(UTF_8);
  private static final KeyPair KEM = kemPair();
  private static final MLDSAPrivateKeyParameters DSA = dsaKey();
  private static final byte[] DSA_PUBLIC = DSA.getPublicKeyParameters().getEncoded();

  private final FakeKmsClient kms = new FakeKmsClient().mlKem(KEM_ARN, KEM).mlDsa(DSA_ARN, DSA);
  private final AwsKmsKeyHolder holder = new AwsKmsKeyHolder(_ -> kms);

  private static KeyPair kemPair() {
    try {
      return KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  private static MLDSAPrivateKeyParameters dsaKey() {
    var generator = new MLDSAKeyPairGenerator();
    generator.init(new MLDSAKeyGenerationParameters(new SecureRandom(), MLDSAParameters.ml_dsa_65));
    return (MLDSAPrivateKeyParameters) generator.generateKeyPair().getPrivate();
  }

  private static String kemPublic() {
    var spki = KEM.getPublic().getEncoded();
    return Base64.getEncoder().encodeToString(Arrays.copyOfRange(spki, SPKI_PREFIX, spki.length));
  }

  private static KeyConfig writerOnlyKem() {
    return KeyConfig.mlKemWriterOnly("kem", KeyAlgs.ML_KEM_768, "kem-1", kemPublic());
  }

  private static KeyConfig heldKem() {
    return KeyConfig.mlKemHeld("kem", KeyAlgs.ML_KEM_768, "kem-1", kemPublic(), KEM_ARN);
  }

  private static KeyConfig localKem() {
    var privateKey = Base64.getEncoder().encodeToString(KEM.getPrivate().getEncoded());
    return KeyConfig.mlKem("kem", KeyAlgs.ML_KEM_768, "kem-1", kemPublic(), privateKey);
  }

  private static Identity heldSigner() {
    return Identity.of(
        "writer",
        new IdentityKey(
            "writer-sid", "ML-DSA-65", DSA_PUBLIC, Optional.empty(), Optional.of(DSA_ARN)));
  }

  private static Identity verifyOnly() {
    return Identity.of(
        "writer",
        new IdentityKey("writer-sid", "ML-DSA-65", DSA_PUBLIC, Optional.empty(), Optional.empty()));
  }

  private BullaBuilder sealer() {
    return Bulla.builder()
        .deployment("prod")
        .key(writerOnlyKem())
        .signer(heldSigner())
        .sealSigner("writer")
        .privateKeyHolder(holder);
  }

  private BullaBuilder reader(KeyConfig key) {
    return Bulla.builder()
        .deployment("prod")
        .openOnly()
        .key(key)
        .verifier(verifyOnly())
        .privateKeyHolder(holder);
  }

  private static KmsClient stub(DecapsulateResponse decapsulated, SignResponse signed) {
    return new KmsClient() {
      @Override
      public DecapsulateResponse decapsulate(DecapsulateRequest request) {
        return decapsulated;
      }

      @Override
      public SignResponse sign(SignRequest request) {
        return signed;
      }

      @Override
      public String serviceName() {
        return SERVICE_NAME;
      }

      @Override
      public void close() {
        // Nothing to release.
      }
    };
  }

  @Nested
  class Holder_identity {

    @Test
    void discovered_through_service_loader() {
      var discovered =
          ServiceLoader.load(PrivateKeyHolder.class).stream()
              .map(ServiceLoader.Provider::type)
              .toList();

      assertThat(discovered).contains(AwsKmsKeyHolder.class);
    }

    @Test
    void holds_a_key_arn() {
      assertThat(new AwsKmsKeyHolder().holds(KEM_ARN)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {ALIAS, "local:kem", "1111aaaa-12ab-34cd-56ef-1234567890ab", ""})
    void holds_nothing_but_a_key_arn(String ref) {
      assertThat(holder.holds(ref)).isFalse();
    }

    @Test
    void a_missing_digest_is_a_configuration_error() {
      assertThatThrownBy(() -> AwsKmsKeyHolder.digest("NO-SUCH-DIGEST"))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage("MessageDigest NO-SUCH-DIGEST is not available");
    }
  }

  @Nested
  class Decapsulate {

    @Test
    void a_kms_held_key_opens_what_a_writer_only_key_and_a_kms_signer_sealed() {
      var envelope = sealer().build().sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();

      var opened =
          reader(heldKem())
              .build()
              .opener(Kind.raw())
              .openDetailed(CTX, Envelope.fromBytes(envelope));

      assertThat(opened.value()).isEqualTo(PLAINTEXT);
    }

    @Test
    void a_local_private_key_opens_what_a_kms_held_key_sealed() {
      var writer =
          Bulla.builder()
              .key(heldKem().withSignatures(SignaturePolicy.OPTIONAL))
              .privateKeyHolder(holder)
              .build();
      var envelope = writer.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
      var reader =
          Bulla.builder().openOnly().key(localKem().withSignatures(SignaturePolicy.OPTIONAL));

      assertThat(
              reader
                  .build()
                  .opener(Kind.raw())
                  .openDetailed(CTX, Envelope.fromBytes(envelope))
                  .value())
          .isEqualTo(PLAINTEXT);
    }

    @Test
    void a_ciphertext_of_another_kem_such_as_x_wing_is_refused_without_calling_kms() {
      var ciphertext = new byte[1120];

      assertThatThrownBy(() -> holder.decapsulate("xwing", KEM_ARN, ciphertext))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage("AWS KMS holds only ML-KEM-768 and ML-KEM-1024 decapsulation keys");
      assertThat(kms.decapsulateRequests()).isEmpty();
    }

    @Test
    void asks_kms_to_decapsulate_with_ml_kem() {
      var ciphertext = new byte[1088];

      holder.decapsulate("kem", KEM_ARN, ciphertext);

      var request = kms.decapsulateRequests().getLast();
      assertThat(request.keyId()).isEqualTo(KEM_ARN);
      assertThat(request.encapsulationAlgorithm()).isEqualTo(EncapsulationAlgorithmSpec.ML_KEM);
      assertThat(request.sharedSecretCiphertextBlob().asByteArray()).isEqualTo(ciphertext);
    }

    @Test
    void throttling_on_open_is_service_unavailable() {
      var envelope = sealer().build().sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
      var reader = reader(heldKem()).build();
      kms.fail(KEM_ARN, AwsErrorsTest.coded("ThrottlingException", 400));

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      var rawOpener = reader.opener(Kind.raw());
      assertThatThrownBy(() -> rawOpener.openDetailed(CTX, envelopeEnv))
          .isInstanceOf(KeyServiceUnavailableException.class)
          .hasMessageContaining("kem");
    }

    @Test
    void access_denied_on_open_fails_generically() {
      var envelope = sealer().build().sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
      var reader = reader(heldKem()).build();
      kms.fail(KEM_ARN, AwsErrorsTest.coded("AccessDeniedException", 400));

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      var rawOpener = reader.opener(Kind.raw());
      assertThatThrownBy(() -> rawOpener.openDetailed(CTX, envelopeEnv))
          .isExactlyInstanceOf(RefusedException.class)
          .hasNoCause();
    }

    @Test
    void a_different_kms_key_fails_generically() {
      var envelope = sealer().build().sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
      var reader = reader(heldKem()).build();
      kms.mlKem(KEM_ARN, kemPair());

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      var rawOpener = reader.opener(Kind.raw());
      assertThatThrownBy(() -> rawOpener.openDetailed(CTX, envelopeEnv))
          .isExactlyInstanceOf(RefusedException.class)
          .hasNoCause();
    }

    @Test
    void a_response_from_another_key_fails_generically() {
      kms.reportKeyId(KEM_ARN, DSA_ARN);
      var ciphertext = new byte[1088];

      assertThatThrownBy(() -> holder.decapsulate("kem", KEM_ARN, ciphertext))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void a_shared_secret_of_the_wrong_length_fails_generically() {
      var response =
          DecapsulateResponse.builder()
              .keyId(KEM_ARN)
              .sharedSecret(SdkBytes.fromByteArray(new byte[31]))
              .build();
      var stubbed = new AwsKmsKeyHolder(_ -> stub(response, null));
      var ciphertext = new byte[1088];

      assertThatThrownBy(() -> stubbed.decapsulate("kem", KEM_ARN, ciphertext))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void a_client_factory_returning_null_is_service_unavailable() {
      var broken = new AwsKmsKeyHolder(_ -> null);
      var ciphertext = new byte[1088];

      assertThatThrownBy(() -> broken.decapsulate("kem", KEM_ARN, ciphertext))
          .isInstanceOf(KeyServiceUnavailableException.class);
    }

    @Test
    void kms_unavailable_at_startup_is_a_configuration_error() {
      kms.fail(KEM_ARN, AwsErrorsTest.coded("ThrottlingException", 400));
      var builder = reader(heldKem());

      assertThatThrownBy(builder::build)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage(
              "key 'kem': private-key-ref could not be checked: the key service was unreachable"
                  + " at startup")
          .hasCauseInstanceOf(KeyServiceUnavailableException.class);
    }

    @Test
    void access_denied_at_startup_is_named_with_its_cause() {
      kms.fail(KEM_ARN, AwsErrorsTest.coded("AccessDeniedException", 400));
      var builder = reader(heldKem());

      assertThatThrownBy(builder::build)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage("key 'kem': private-key-ref could not be checked: RefusedException")
          .hasCauseInstanceOf(RefusedException.class);
    }

    @Test
    void a_kms_key_that_does_not_match_the_public_key_is_refused_at_startup() {
      kms.mlKem(KEM_ARN, kemPair());
      var builder = reader(heldKem());

      assertThatThrownBy(builder::build)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("does not match the public key: private-key-ref");
    }
  }

  @Nested
  class Sign {

    @Test
    void signs_the_fips_204_external_mu_with_ml_dsa_shake_256() throws CryptoException {
      var message = "message".getBytes(UTF_8);
      var verifier = new MLDSASigner();
      verifier.init(false, DSA.getPublicKeyParameters());
      verifier.update(message, 0, message.length);
      var expectedMu = verifier.generateMu();

      holder.signer("writer", DSA_ARN, "ML-DSA-65", DSA_PUBLIC).sign(message);

      var request = kms.signRequests().getLast();
      assertThat(request.keyId()).isEqualTo(DSA_ARN);
      assertThat(request.messageType()).isEqualTo(MessageType.EXTERNAL_MU);
      assertThat(request.signingAlgorithm()).isEqualTo(SigningAlgorithmSpec.ML_DSA_SHAKE_256);
      assertThat(request.message().asByteArray()).isEqualTo(expectedMu);
    }

    @Test
    void a_signature_input_over_the_4096_byte_raw_limit_verifies() {
      var bulla = sealer().build();
      var big = Context.of("blob", "x".repeat(4000));
      var envelope = bulla.sealer(Kind.raw()).seal(big, PLAINTEXT).bytes();

      assertThat(
              reader(heldKem())
                  .build()
                  .opener(Kind.raw())
                  .openDetailed(big, Envelope.fromBytes(envelope))
                  .value())
          .isEqualTo(PLAINTEXT);
    }

    @Test
    void a_local_key_envelope_signed_through_kms_opens_with_only_the_public_key() {
      // The builder shape of
      // AwsKmsLiveTest.ml_dsa_held_in_kms_signs_envelopes_a_public_key_verifies.
      var key =
          KeyConfig.local("local", "local-live", Base64.getEncoder().encodeToString(new byte[32]));
      var big = Context.of("blob", "x".repeat(4000));
      var writer =
          Bulla.builder()
              .deployment("live")
              .key(key)
              .signer(heldSigner())
              .sealSigner("writer")
              .privateKeyHolder(holder)
              .build();
      var envelope = writer.sealer(Kind.raw()).seal(big, PLAINTEXT).bytes();
      var reader =
          Bulla.builder()
              .deployment("live")
              .openOnly()
              .key(key.withSignatures(SignaturePolicy.REQUIRED))
              .verifier(verifyOnly())
              .build();

      assertThat(reader.opener(Kind.raw()).openDetailed(big, Envelope.fromBytes(envelope)).value())
          .isEqualTo(PLAINTEXT);
    }

    @Test
    void refuses_an_alg_kms_cannot_sign_with() {
      assertThatThrownBy(() -> holder.signer("w", DSA_ARN, "SLH-DSA-SHA2-128s", DSA_PUBLIC))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage("AWS KMS signs only with ML-DSA-44, ML-DSA-65 and ML-DSA-87");
    }

    @Test
    void throttling_on_seal_is_service_unavailable() {
      var bulla = sealer().build();
      kms.fail(DSA_ARN, AwsErrorsTest.coded("ThrottlingException", 400));

      var rawSealer = bulla.sealer(Kind.raw());
      assertThatThrownBy(() -> rawSealer.seal(CTX, PLAINTEXT))
          .isInstanceOf(KeyServiceUnavailableException.class)
          .hasMessageContaining("writer");
    }

    @Test
    void access_denied_on_seal_is_key_unusable() {
      var bulla = sealer().build();
      kms.fail(DSA_ARN, AwsErrorsTest.coded("AccessDeniedException", 400));

      var rawSealer = bulla.sealer(Kind.raw());
      assertThatThrownBy(() -> rawSealer.seal(CTX, PLAINTEXT))
          .isInstanceOf(KeyUnusableException.class)
          .hasMessageContaining("writer");
    }

    @Test
    void a_response_from_another_key_is_key_unusable() {
      var signer = holder.signer("writer", DSA_ARN, "ML-DSA-65", DSA_PUBLIC);
      kms.reportKeyId(DSA_ARN, KEM_ARN);
      var message = new byte[1];

      assertThatThrownBy(() -> signer.sign(message)).isInstanceOf(KeyUnusableException.class);
    }

    @Test
    void a_response_without_a_signature_is_key_unusable() {
      var response = SignResponse.builder().keyId(DSA_ARN).build();
      var signer =
          new AwsKmsKeyHolder(_ -> stub(null, response))
              .signer("writer", DSA_ARN, "ML-DSA-65", DSA_PUBLIC);
      var message = new byte[1];

      assertThatThrownBy(() -> signer.sign(message)).isInstanceOf(KeyUnusableException.class);
    }

    @Test
    void kms_unavailable_at_startup_is_a_configuration_error() {
      kms.fail(DSA_ARN, AwsErrorsTest.coded("ThrottlingException", 400));
      var builder = sealer();

      assertThatThrownBy(builder::build)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage(
              "signer 'writer': key 'writer-sid': private-key-ref could not be checked: the key service was"
                  + " unreachable at startup")
          .hasCauseInstanceOf(KeyServiceUnavailableException.class);
    }

    @Test
    void access_denied_at_startup_is_named_with_its_cause() {
      kms.fail(DSA_ARN, AwsErrorsTest.coded("AccessDeniedException", 400));
      var builder = sealer();

      assertThatThrownBy(builder::build)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage(
              "signer 'writer': key 'writer-sid': private-key-ref could not be checked: KeyUnusableException")
          .hasCauseInstanceOf(KeyUnusableException.class);
    }

    @Test
    void a_kms_key_that_does_not_match_the_public_key_is_refused_at_startup() {
      kms.mlDsa(DSA_ARN, dsaKey());
      var builder = sealer();

      assertThatThrownBy(builder::build)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage(
              "signer 'writer': key 'writer-sid': private-key-ref does not match public-key");
    }

    @Test
    void the_signer_prints_no_arn() {
      var signer = holder.signer("writer", DSA_ARN, "ML-DSA-65", DSA_PUBLIC);

      assertThat(signer).hasToString("Signer[AWS KMS]");
    }
  }
}
