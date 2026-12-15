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

import com.google.api.gax.rpc.StatusCode.Code;
import com.google.cloud.kms.v1.AsymmetricSignRequest;
import com.google.cloud.kms.v1.AsymmetricSignResponse;
import com.google.cloud.kms.v1.CryptoKeyVersion.CryptoKeyVersionAlgorithm;
import com.google.cloud.kms.v1.DecapsulateRequest;
import com.google.cloud.kms.v1.DecapsulateResponse;
import com.google.cloud.kms.v1.GetPublicKeyRequest;
import com.google.cloud.kms.v1.KeyManagementServiceClient;
import com.google.cloud.kms.v1.PublicKey.PublicKeyFormat;
import com.google.protobuf.ByteString;
import com.google.protobuf.Int64Value;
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
import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.signers.SLHDSASigner;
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

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class GcpKmsKeyHolderTest {

  private static final String RING = "projects/acme-prod/locations/us-east1/keyRings/bulla";
  private static final String KEM_REF = RING + "/cryptoKeys/kem/cryptoKeyVersions/1";
  private static final String DSA_REF = RING + "/cryptoKeys/dsa/cryptoKeyVersions/3";
  private static final int SPKI_PREFIX = 22;
  private static final Context CTX = Context.of("table", "patients", "id", "42");
  private static final byte[] PLAINTEXT = "the record".getBytes(UTF_8);
  private static final KeyPair KEM = kemPair();
  private static final MLDSAPrivateKeyParameters DSA = dsaKey();
  private static final byte[] DSA_PUBLIC = DSA.getPublicKeyParameters().getEncoded();
  private static final String SLH_REF = RING + "/cryptoKeys/slh/cryptoKeyVersions/1";
  private static final String SLH_DSA = "SLH-DSA-SHA2-128s";
  private static final SLHDSAPrivateKeyParameters SLH = slhKey();
  private static final byte[] SLH_PUBLIC = SLH.getPublicKey();

  private final FakeKms kms =
      new FakeKms()
          .mlKem(KEM_REF, KEM)
          .mlDsa(DSA_REF, DSA, CryptoKeyVersionAlgorithm.PQ_SIGN_ML_DSA_65_EXTERNAL_MU)
          .slhDsa(SLH_REF, SLH, CryptoKeyVersionAlgorithm.PQ_SIGN_SLH_DSA_SHA2_128S);
  private final GcpKmsKeyHolder holder = new GcpKmsKeyHolder(kms.client());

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

  private static SLHDSAPrivateKeyParameters slhKey() {
    var generator = new SLHDSAKeyPairGenerator();
    generator.init(
        new SLHDSAKeyGenerationParameters(new SecureRandom(), SLHDSAParameters.sha2_128s));
    return (SLHDSAPrivateKeyParameters) generator.generateKeyPair().getPrivate();
  }

  private static String kemPublic() {
    var spki = KEM.getPublic().getEncoded();
    return Base64.getEncoder().encodeToString(Arrays.copyOfRange(spki, SPKI_PREFIX, spki.length));
  }

  private static KeyConfig writerOnlyKem() {
    return KeyConfig.mlKemWriterOnly("kem", KeyAlgs.ML_KEM_768, "kem-1", kemPublic());
  }

  private static KeyConfig heldKem() {
    return KeyConfig.mlKemHeld("kem", KeyAlgs.ML_KEM_768, "kem-1", kemPublic(), KEM_REF);
  }

  private static KeyConfig localKem() {
    var privateKey = Base64.getEncoder().encodeToString(KEM.getPrivate().getEncoded());
    return KeyConfig.mlKem("kem", KeyAlgs.ML_KEM_768, "kem-1", kemPublic(), privateKey);
  }

  private static Identity heldSigner() {
    return Identity.of(
        "writer",
        new IdentityKey(
            "writer-sid", "ML-DSA-65", DSA_PUBLIC, Optional.empty(), Optional.of(DSA_REF)));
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

  @Nested
  class Holder_identity {

    @Test
    void discovered_through_service_loader() {
      var discovered =
          ServiceLoader.load(PrivateKeyHolder.class).stream()
              .map(ServiceLoader.Provider::type)
              .toList();

      assertThat(discovered).contains(GcpKmsKeyHolder.class);
    }

    @Test
    void holds_a_crypto_key_version_name() {
      assertThat(new GcpKmsKeyHolder().holds(KEM_REF)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          RING + "/cryptoKeys/kem",
          RING + "/cryptoKeys/kem/cryptoKeyVersions/0",
          RING + "/cryptoKeys/kem/cryptoKeyVersions/x",
          "arn:aws:kms:us-east-2:111122223333:key/1111aaaa-12ab-34cd-56ef-1234567890ab",
          "local:kem",
          ""
        })
    void holds_nothing_but_a_crypto_key_version_name(String ref) {
      assertThat(holder.holds(ref)).isFalse();
    }

    @Test
    void a_null_client_is_refused() {
      KeyManagementServiceClient none = null;

      assertThatThrownBy(() -> new GcpKmsKeyHolder(none))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("client");
    }

    @Test
    void a_missing_digest_is_a_configuration_error() {
      assertThatThrownBy(() -> GcpKmsKeyHolder.digest("NO-SUCH-DIGEST"))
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
    void asks_kms_to_decapsulate_with_the_key_version() {
      var ciphertext = new byte[1088];

      holder.decapsulate("kem", KEM_REF, ciphertext);

      var request = kms.requests(DecapsulateRequest.class).getLast();
      assertThat(request.getName()).isEqualTo(KEM_REF);
      assertThat(request.getCiphertext().toByteArray()).isEqualTo(ciphertext);
    }

    @Test
    void unavailable_on_open_is_service_unavailable() {
      var envelope = sealer().build().sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
      var reader = reader(heldKem()).build();
      kms.fail(KEM_REF, Code.UNAVAILABLE);

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      var rawOpener = reader.opener(Kind.raw());
      assertThatThrownBy(() -> rawOpener.openDetailed(CTX, envelopeEnv))
          .isInstanceOf(KeyServiceUnavailableException.class)
          .hasMessageContaining("kem");
    }

    @Test
    void permission_denied_on_open_is_key_unusable() {
      var ciphertext = new byte[1088];
      kms.fail(KEM_REF, Code.PERMISSION_DENIED);

      assertThatThrownBy(() -> holder.decapsulate("kem", KEM_REF, ciphertext))
          .isExactlyInstanceOf(KeyUnusableException.class)
          .hasMessage("key 'kem' is unusable");
    }

    @Test
    void a_different_kms_key_fails_generically() {
      var envelope = sealer().build().sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
      var reader = reader(heldKem()).build();
      kms.mlKem(KEM_REF, kemPair());

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      var rawOpener = reader.opener(Kind.raw());
      assertThatThrownBy(() -> rawOpener.openDetailed(CTX, envelopeEnv))
          .isExactlyInstanceOf(RefusedException.class)
          .hasNoCause();
    }

    @Test
    void a_shared_secret_that_fails_its_crc32c_is_service_unavailable() {
      kms.reply(
          DecapsulateResponse.newBuilder()
              .setSharedSecret(ByteString.copyFrom(new byte[32]))
              .setSharedSecretCrc32C(FakeKms.crc32c(new byte[32]) + 1)
              .build());
      var ciphertext = new byte[1088];

      assertThatThrownBy(() -> holder.decapsulate("kem", KEM_REF, ciphertext))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class)
          .hasMessageContaining("'kem'");
    }

    @Test
    void a_shared_secret_of_the_wrong_length_fails_generically() {
      kms.reply(
          DecapsulateResponse.newBuilder()
              .setSharedSecret(ByteString.copyFrom(new byte[31]))
              .build());
      var ciphertext = new byte[1088];

      assertThatThrownBy(() -> holder.decapsulate("kem", KEM_REF, ciphertext))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void kms_unavailable_at_startup_is_a_configuration_error() {
      kms.fail(KEM_REF, Code.UNAVAILABLE);
      var builder = reader(heldKem());

      assertThatThrownBy(builder::build)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage(
              "key 'kem': private-key-ref could not be checked: the key service was unreachable"
                  + " at startup")
          .hasCauseInstanceOf(KeyServiceUnavailableException.class);
    }

    @Test
    void permission_denied_at_startup_is_named_with_its_cause() {
      kms.fail(KEM_REF, Code.PERMISSION_DENIED);
      var builder = reader(heldKem());

      assertThatThrownBy(builder::build)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage("key 'kem': private-key-ref could not be checked: KeyUnusableException")
          .hasCauseInstanceOf(KeyUnusableException.class);
    }

    @Test
    void a_kms_key_that_does_not_match_the_public_key_is_refused_at_startup() {
      kms.mlKem(KEM_REF, kemPair());
      var builder = reader(heldKem());

      assertThatThrownBy(builder::build)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("does not match the public key: private-key-ref");
    }
  }

  @Nested
  class Sign {

    @Test
    void signs_the_fips_204_external_mu_as_the_digest() throws CryptoException {
      var message = "message".getBytes(UTF_8);
      var verifier = new MLDSASigner();
      verifier.init(false, DSA.getPublicKeyParameters());
      verifier.update(message, 0, message.length);
      var expectedMu = verifier.generateMu();

      holder.signer("writer", DSA_REF, "ML-DSA-65", DSA_PUBLIC).sign(message);

      var request = kms.requests(AsymmetricSignRequest.class).getLast();
      assertThat(request.getName()).isEqualTo(DSA_REF);
      assertThat(request.getData().isEmpty()).isTrue();
      assertThat(request.getDigest().getExternalMu().toByteArray()).isEqualTo(expectedMu);
    }

    @Test
    void reads_the_key_versions_algorithm_in_the_nist_pqc_format() {
      holder.signer("writer", DSA_REF, "ML-DSA-65", DSA_PUBLIC);

      var request = kms.requests(GetPublicKeyRequest.class).getLast();
      assertThat(request.getName()).isEqualTo(DSA_REF);
      assertThat(request.getPublicKeyFormat()).isEqualTo(PublicKeyFormat.NIST_PQC);
    }

    @Test
    void a_signature_input_over_4096_bytes_verifies() {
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
      // GcpKmsLiveTest.ml_dsa_held_in_kms_signs_envelopes_a_public_key_verifies.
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
      assertThatThrownBy(() -> holder.signer("w", DSA_REF, "SLH-DSA-SHA2-128f", DSA_PUBLIC))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage(
              "Cloud KMS signs only with ML-DSA-44, ML-DSA-65, ML-DSA-87 and SLH-DSA-SHA2-128s");
    }

    @Test
    void refuses_a_pure_ml_dsa_key_naming_the_external_mu_algorithm() {
      kms.mlDsa(DSA_REF, DSA, CryptoKeyVersionAlgorithm.PQ_SIGN_ML_DSA_65);

      assertThatThrownBy(() -> holder.signer("w", DSA_REF, "ML-DSA-65", DSA_PUBLIC))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage(
              "the Cloud KMS key version's algorithm is PQ_SIGN_ML_DSA_65; ML-DSA-65 needs"
                  + " PQ_SIGN_ML_DSA_65_EXTERNAL_MU, because Bulla signs an externally computed"
                  + " mu");
    }

    @Test
    void a_pure_ml_dsa_key_is_refused_at_startup_with_the_reason_as_the_cause() {
      kms.mlDsa(DSA_REF, DSA, CryptoKeyVersionAlgorithm.PQ_SIGN_ML_DSA_65);
      var builder = sealer();

      assertThatThrownBy(builder::build)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage(
              "signer 'writer': key 'writer-sid': private-key-ref cannot sign with ML-DSA-65")
          .cause()
          .hasMessageContaining("needs PQ_SIGN_ML_DSA_65_EXTERNAL_MU");
    }

    @Test
    void a_key_of_another_parameter_set_is_refused() {
      kms.mlDsa(DSA_REF, DSA, CryptoKeyVersionAlgorithm.PQ_SIGN_ML_DSA_87_EXTERNAL_MU);

      assertThatThrownBy(() -> holder.signer("w", DSA_REF, "ML-DSA-65", DSA_PUBLIC))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("is PQ_SIGN_ML_DSA_87_EXTERNAL_MU;");
    }

    @Test
    void unavailable_reading_the_algorithm_is_service_unavailable() {
      kms.fail(DSA_REF, Code.UNAVAILABLE);

      assertThatThrownBy(() -> holder.signer("w", DSA_REF, "ML-DSA-65", DSA_PUBLIC))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class);
    }

    @Test
    void kms_unavailable_at_startup_is_a_configuration_error() {
      kms.fail(DSA_REF, Code.UNAVAILABLE);
      var builder = sealer();

      assertThatThrownBy(builder::build)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage(
              "signer 'writer': key 'writer-sid': private-key-ref could not be checked: the key service was"
                  + " unreachable at startup")
          .hasCauseInstanceOf(KeyServiceUnavailableException.class);
    }

    @Test
    void permission_denied_at_startup_is_named_with_its_cause() {
      kms.fail(DSA_REF, Code.PERMISSION_DENIED);
      var builder = sealer();

      assertThatThrownBy(builder::build)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage(
              "signer 'writer': key 'writer-sid': private-key-ref could not be checked: KeyUnusableException")
          .hasCauseInstanceOf(KeyUnusableException.class);
    }

    @Test
    void unavailable_on_seal_is_service_unavailable() {
      var bulla = sealer().build();
      kms.fail(DSA_REF, Code.RESOURCE_EXHAUSTED);

      var rawSealer = bulla.sealer(Kind.raw());
      assertThatThrownBy(() -> rawSealer.seal(CTX, PLAINTEXT))
          .isInstanceOf(KeyServiceUnavailableException.class)
          .hasMessageContaining("writer");
    }

    @Test
    void permission_denied_on_seal_is_key_unusable() {
      var bulla = sealer().build();
      kms.fail(DSA_REF, Code.PERMISSION_DENIED);

      var rawSealer = bulla.sealer(Kind.raw());
      assertThatThrownBy(() -> rawSealer.seal(CTX, PLAINTEXT))
          .isInstanceOf(KeyUnusableException.class)
          .hasMessageContaining("writer");
    }

    @Test
    void a_response_from_another_key_version_is_key_unusable() {
      var signer = holder.signer("writer", DSA_REF, "ML-DSA-65", DSA_PUBLIC);
      kms.reportName(DSA_REF, KEM_REF);
      var message = new byte[1];

      assertThatThrownBy(() -> signer.sign(message)).isInstanceOf(KeyUnusableException.class);
    }

    @Test
    void a_signature_that_fails_its_crc32c_is_service_unavailable() {
      var signer = holder.signer("writer", DSA_REF, "ML-DSA-65", DSA_PUBLIC);
      kms.reply(
          AsymmetricSignResponse.newBuilder()
              .setName(DSA_REF)
              .setSignature(ByteString.copyFrom(new byte[3309]))
              .setSignatureCrc32C(Int64Value.of(FakeKms.crc32c(new byte[3309]) + 1))
              .build());
      var message = new byte[1];

      assertThatThrownBy(() -> signer.sign(message))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class);
    }

    @Test
    void a_response_without_a_signature_is_key_unusable() {
      var signer = holder.signer("writer", DSA_REF, "ML-DSA-65", DSA_PUBLIC);
      kms.reply(AsymmetricSignResponse.newBuilder().setName(DSA_REF).build());
      var message = new byte[1];

      assertThatThrownBy(() -> signer.sign(message)).isInstanceOf(KeyUnusableException.class);
    }

    @Test
    void a_kms_key_that_does_not_match_the_public_key_is_refused_at_startup() {
      kms.mlDsa(DSA_REF, dsaKey(), CryptoKeyVersionAlgorithm.PQ_SIGN_ML_DSA_65_EXTERNAL_MU);
      var builder = sealer();

      assertThatThrownBy(builder::build)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage(
              "signer 'writer': key 'writer-sid': private-key-ref does not match public-key");
    }

    @Test
    void the_signer_prints_no_resource_name() {
      var signer = holder.signer("writer", DSA_REF, "ML-DSA-65", DSA_PUBLIC);

      assertThat(signer).hasToString("Signer[Cloud KMS]");
    }
  }

  @Nested
  class SignSlhDsa {

    @Test
    void signs_the_message_itself_as_data_and_bouncy_castle_verifies() {
      var message = "message".getBytes(UTF_8);

      var signature = holder.signer("writer", SLH_REF, SLH_DSA, SLH_PUBLIC).sign(message);

      var request = kms.requests(AsymmetricSignRequest.class).getLast();
      assertThat(request.getName()).isEqualTo(SLH_REF);
      assertThat(request.hasDigest()).isFalse();
      assertThat(request.getData().toByteArray()).isEqualTo(message);
      var verifier = new SLHDSASigner();
      verifier.init(false, new SLHDSAPublicKeyParameters(SLHDSAParameters.sha2_128s, SLH_PUBLIC));
      assertThat(verifier.verifySignature(message, signature)).isTrue();
    }

    @Test
    void a_local_key_envelope_signed_through_kms_opens_with_only_the_public_key() {
      var key =
          KeyConfig.local("local", "local-1", Base64.getEncoder().encodeToString(new byte[32]));
      var writer =
          Bulla.builder()
              .deployment("prod")
              .key(key)
              .signer(
                  Identity.of(
                      "writer",
                      new IdentityKey(
                          "writer-sid",
                          SLH_DSA,
                          SLH_PUBLIC,
                          Optional.empty(),
                          Optional.of(SLH_REF))))
              .sealSigner("writer")
              .privateKeyHolder(holder)
              .build();
      var envelope = writer.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
      var reader =
          Bulla.builder()
              .deployment("prod")
              .openOnly()
              .key(key.withSignatures(SignaturePolicy.REQUIRED))
              .verifier(
                  Identity.of(
                      "writer",
                      new IdentityKey(
                          "writer-sid", SLH_DSA, SLH_PUBLIC, Optional.empty(), Optional.empty())))
              .build();

      assertThat(reader.opener(Kind.raw()).openDetailed(CTX, Envelope.fromBytes(envelope)).value())
          .isEqualTo(PLAINTEXT);
    }

    @Test
    void refuses_a_key_version_of_another_algorithm() {
      kms.slhDsa(SLH_REF, SLH, CryptoKeyVersionAlgorithm.PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256);

      assertThatThrownBy(() -> holder.signer("w", SLH_REF, SLH_DSA, SLH_PUBLIC))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage(
              "the Cloud KMS key version's algorithm is PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256;"
                  + " SLH-DSA-SHA2-128s needs PQ_SIGN_SLH_DSA_SHA2_128S");
    }

    @Test
    void refuses_an_ml_dsa_alg_on_an_slh_dsa_key_version() {
      assertThatThrownBy(() -> holder.signer("w", SLH_REF, "ML-DSA-65", SLH_PUBLIC))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageStartingWith(
              "the Cloud KMS key version's algorithm is PQ_SIGN_SLH_DSA_SHA2_128S; ML-DSA-65");
    }

    @Test
    void a_message_over_the_64_kib_cloud_kms_takes_is_key_unusable() {
      var signer = holder.signer("writer", SLH_REF, SLH_DSA, SLH_PUBLIC);
      var message = new byte[65_537];

      assertThatThrownBy(() -> signer.sign(message)).isInstanceOf(KeyUnusableException.class);
    }
  }
}
