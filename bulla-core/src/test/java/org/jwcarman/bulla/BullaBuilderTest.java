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
package org.jwcarman.bulla;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.jwcarman.bulla.ConfigFixtures.key;
import static org.jwcarman.bulla.ConfigFixtures.local;
import static org.jwcarman.bulla.ConfigFixtures.pair;
import static org.jwcarman.bulla.ConfigFixtures.rawPublic;
import static org.jwcarman.bulla.ConfigFixtures.seed;
import static org.jwcarman.bulla.ConfigFixtures.signer;
import static org.jwcarman.bulla.ConfigFixtures.signingKey;
import static org.jwcarman.bulla.ConfigFixtures.verifyOnly;
import static org.jwcarman.bulla.ConfigFixtures.verifyingKey;

import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.ResourceBundle;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.internal.engine.TrustedSigner;
import org.jwcarman.bulla.spi.KeySettings;
import org.jwcarman.bulla.spi.SuiteHash;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class BullaBuilderTest {

  private static final String ADD_ON_KEM = "FRODO-KEM-1344";

  private static KeyPair dsa44;
  private static KeyPair dsa65;
  private static KeyPair dsa65Other;
  private static KeyPair dsa87;
  private static KeyPair kem768;

  @BeforeAll
  static void generateKeyPairs() {
    kem768 = pair("ML-KEM-768");
    dsa44 = pair("ML-DSA-44");
    dsa65 = pair("ML-DSA-65");
    dsa65Other = pair("ML-DSA-65");
    dsa87 = pair("ML-DSA-87");
  }

  private static Identity api() {
    return signer("api", "api-sid", "ML-DSA-65", dsa65);
  }

  /** A writer-only ML-KEM-768-SHA256 key named {@code kem}. */
  private static KeyConfig kemKey(Optional<SignaturePolicy> signatures) {
    var publicKey = Base64.getEncoder().encodeToString(rawPublic(kem768));
    return new KeyConfig(
        "kem",
        "ML-KEM-768-SHA256",
        "kem-kid",
        KeyState.ACTIVE,
        signatures,
        List.of(),
        KeySettings.of(Map.of("public-key", publicKey)));
  }

  private static KeyConfig required(String name) {
    return key(
        name,
        ConfigFixtures.LOCAL_ALG,
        name + "-kid",
        KeyState.ACTIVE,
        Optional.of(SignaturePolicy.REQUIRED));
  }

  private static KeyConfig decryptOnly(String name) {
    return key(
        name, ConfigFixtures.LOCAL_ALG, name + "-kid", KeyState.DECRYPT_ONLY, Optional.empty());
  }

  private static void assertRefused(BullaBuilder builder, String... fragments) {
    assertThatThrownBy(builder::build)
        .isExactlyInstanceOf(ConfigurationException.class)
        .hasMessageContainingAll(fragments);
  }

  @Nested
  class Defaults {

    @Test
    void single_local_key_is_the_default_seal_key() {
      var local = local("a");
      var bulla = Bulla.builder().key(local).build();

      assertThat(bulla.policy().sealKeys()).containsExactly(local);
    }

    @Test
    void cipher_frame_size_and_deployment_default_safely() {
      var policy = Bulla.builder().key(local("a")).build().policy();

      assertThat(policy.sealCipher().id()).isEqualTo(Ciphers.AES_256_GCM);
      assertThat(policy.frameSize()).isEqualTo(65_536);
      assertThat(policy.deployment()).isEmpty();
      assertThat(policy.sealSigner()).isEmpty();
    }

    @Test
    void settings_are_carried_into_the_policy() {
      var signer = api();
      var bulla =
          Bulla.builder()
              .deployment("prod")
              .sealCipher(Ciphers.CHACHA20_POLY1305)
              .key(local("a"))
              .signer(signer)
              .sealSigner("api")
              .build();
      var policy = bulla.policy();

      assertThat(policy.deployment()).isEqualTo("prod");
      assertThat(policy.sealCipher().id()).isEqualTo(Ciphers.CHACHA20_POLY1305);
      assertThat(policy.frameSize()).isEqualTo(65_536);
      assertThat(policy.sealSigner())
          .get()
          .extracting(TrustedSigner::key)
          .isEqualTo(signer.keys().getFirst());
      assertThat(policy.trustedSigner("api-sid"))
          .get()
          .extracting(TrustedSigner::identity)
          .isEqualTo("api");
    }

    @Test
    void a_null_logger_is_refused() {
      assertThatThrownBy(() -> new BullaBuilder(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("logger");
    }

    @Test
    void reusing_a_builder_after_build_leaves_the_built_policy_alone() {
      var first = local("a");
      var builder = Bulla.builder().key(first);
      var policy = builder.build().policy();
      builder.key(local("b")).forbidKid("a-kid");

      assertThat(policy.sealKeys()).containsExactly(first);
      assertThat(policy.matchSlot(ConfigFixtures.LOCAL_ALG, "a-kid")).containsSame(first);
      assertThat(policy.matchSlot(ConfigFixtures.LOCAL_ALG, "b-kid")).isEmpty();
      assertThat(policy.frameSize()).isEqualTo(65_536);
    }

    @Test
    void the_built_instance_has_the_built_in_wrappers() {
      var bulla = Bulla.builder().key(local("a")).build();

      assertThat(bulla.algorithms().wrapper("LOCAL-HKDF-SHA256")).isPresent();
      assertThat(bulla.algorithms().wrapper("ML-KEM-768-SHA256")).isPresent();
      assertThat(bulla.algorithms().wrapper("ML-KEM-1024-SHA256")).isPresent();
    }
  }

  @Nested
  class Null_arguments {

    @Test
    void a_null_deployment_is_refused() {
      var builder = Bulla.builder();

      assertThatThrownBy(() -> builder.deployment(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("deployment");
    }

    @Test
    void a_null_key_is_refused() {
      var builder = Bulla.builder();

      assertThatThrownBy(() -> builder.key(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("key");
    }

    @Test
    void a_null_signer_is_refused() {
      var builder = Bulla.builder();

      assertThatThrownBy(() -> builder.signer(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("identity");
    }

    @Test
    void a_null_verifier_is_refused() {
      var builder = Bulla.builder();

      assertThatThrownBy(() -> builder.verifier(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("identity");
    }

    @Test
    void a_null_seal_signer_name_is_refused() {
      var builder = Bulla.builder();

      assertThatThrownBy(() -> builder.sealSigner(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("identityName");
    }

    @Test
    void a_null_seal_cipher_is_refused() {
      var builder = Bulla.builder();

      assertThatThrownBy(() -> builder.sealCipher(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("id");
    }

    @Test
    void a_null_key_wrapper_is_refused() {
      var builder = Bulla.builder();

      assertThatThrownBy(() -> builder.keyWrapper(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("wrapper");
    }

    @Test
    void a_null_forbidden_kid_is_refused() {
      var builder = Bulla.builder();

      assertThatThrownBy(() -> builder.forbidKid(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("kid");
    }

    @Test
    void a_null_forbidden_alg_is_refused() {
      var builder = Bulla.builder();

      assertThatThrownBy(() -> builder.forbidAlg(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("alg");
    }

    @Test
    void a_null_allowed_cipher_is_refused() {
      var builder = Bulla.builder();

      assertThatThrownBy(() -> builder.allowCipher(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("id");
    }

    @Test
    void a_null_data_cipher_is_refused() {
      var builder = Bulla.builder();

      assertThatThrownBy(() -> builder.dataCipher(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("cipher");
    }

    @Test
    void a_null_signature_scheme_is_refused() {
      var builder = Bulla.builder();

      assertThatThrownBy(() -> builder.signatureScheme(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("scheme");
    }
  }

  @Nested
  class Keys {

    @Test
    void no_keys_refused() {
      assertRefused(Bulla.builder(), "no key is configured", "key(KeyConfig)");
    }

    @ParameterizedTest
    @CsvSource({
      "AWS-KMS-AES-256-GCM-SHA256,bulla-aws-kms",
      "AWS-KMS-AES-256-GCM-SHA384,bulla-aws-kms",
      "GCP-KMS-AES-256-GCM-SHA256,bulla-gcp-kms",
      "GCP-KMS-AES-256-GCM-SHA384,bulla-gcp-kms",
      "AZURE-KV-AES-256-GCM-SHA256,bulla-azure-keyvault",
      "AZURE-KV-AES-256-GCM-SHA384,bulla-azure-keyvault",
      "OPENBAO-AES-256-GCM-SHA256,bulla-openbao",
      "OPENBAO-AES-256-GCM-SHA384,bulla-openbao",
      "OPENBAO-CHACHA20-POLY1305-SHA256,bulla-openbao",
      "X-WING-DRAFT-11-SHA256,bulla-bouncycastle",
      "HQC-128-20261012-SHA256,bulla-bouncycastle",
      "HQC-192-20261012-SHA256,bulla-bouncycastle",
      "HQC-256-20261012-SHA256,bulla-bouncycastle",
      "PKCS11-SP800-108-HMAC-SHA256,bulla-pkcs11",
      "PKCS11-SP800-108-HMAC-SHA384,bulla-pkcs11"
    })
    void unknown_alg_names_missing_module(String alg, String module) {
      var builder =
          Bulla.builder().key(key("cloud", alg, "cloud-kid", KeyState.ACTIVE, Optional.empty()));

      assertRefused(builder, "key 'cloud'", "alg " + alg, "module " + module);
    }

    @Test
    void an_alg_nobody_provides_is_called_unknown() {
      var builder =
          Bulla.builder().key(key("odd", "ROT13", "odd-kid", KeyState.ACTIVE, Optional.empty()));

      assertRefused(builder, "key 'odd'", "alg ROT13 is unknown");
    }

    @Test
    void an_explicit_wrapper_supplies_a_missing_module() {
      var stub = StubKeyWrapper.withEquivalents("AWS-KMS-AES-256-GCM-SHA256");
      var builder =
          Bulla.builder()
              .keyWrapper(stub)
              .key(
                  key(
                      "cloud",
                      "AWS-KMS-AES-256-GCM-SHA256",
                      "cloud-kid",
                      KeyState.ACTIVE,
                      Optional.empty()));

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @Test
    void an_explicit_wrapper_may_not_replace_a_built_in() {
      var stub = new StubKeyWrapper(ConfigFixtures.LOCAL_ALG);
      var builder = Bulla.builder().keyWrapper(stub).key(local("a"));

      assertRefused(builder, "key wrapper LOCAL-HKDF-SHA256", "built-in");
    }

    @Test
    void duplicate_names_refused() {
      var builder =
          Bulla.builder()
              .key(local("a"))
              .key(
                  key(
                      "a",
                      ConfigFixtures.LOCAL_ALG,
                      "other-kid",
                      KeyState.ACTIVE,
                      Optional.empty()));

      assertRefused(builder, "key 'a'", "name is used twice");
    }

    @Test
    void duplicate_kid_refused() {
      var builder =
          Bulla.builder()
              .key(local("a"))
              .key(key("b", ConfigFixtures.LOCAL_ALG, "a-kid", KeyState.ACTIVE, Optional.empty()));

      assertRefused(builder, "key 'b'", "kid is used twice");
    }

    @Test
    void a_kid_of_2048_bytes_is_accepted() {
      var kid = "k".repeat(2048);
      var builder =
          Bulla.builder()
              .key(key("a", ConfigFixtures.LOCAL_ALG, kid, KeyState.ACTIVE, Optional.empty()));

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @Test
    void a_kid_of_2049_bytes_is_refused() {
      var kid = "k".repeat(2049);
      var builder =
          Bulla.builder()
              .key(key("a", ConfigFixtures.LOCAL_ALG, kid, KeyState.ACTIVE, Optional.empty()));

      assertRefused(builder, "key 'a'", "kid is longer than 2048 bytes");
    }

    @Test
    void kid_length_counts_utf8_bytes_not_characters() {
      var kid = "\u00E9".repeat(1025);
      var builder =
          Bulla.builder()
              .key(key("a", ConfigFixtures.LOCAL_ALG, kid, KeyState.ACTIVE, Optional.empty()));

      assertRefused(builder, "key 'a'", "kid is longer than 2048 bytes");
    }

    @Test
    void equivalents_on_local_key_refused() {
      var builder =
          Bulla.builder()
              .key(ConfigFixtures.withEquivalents("a", ConfigFixtures.LOCAL_ALG, List.of("x")));

      assertRefused(builder, "key 'a'", "equivalents are not allowed", ConfigFixtures.LOCAL_ALG);
    }

    @Test
    void equivalents_are_refused_when_the_wrapper_does_not_allow_them() {
      var builder =
          Bulla.builder()
              .keyWrapper(new StubKeyWrapper("ACME-KMS"))
              .key(ConfigFixtures.withEquivalents("a", "ACME-KMS", List.of("x")));

      assertRefused(builder, "key 'a'", "equivalents are not allowed", "ACME-KMS");
    }

    @Test
    void equivalents_are_accepted_when_an_add_on_wrapper_allows_them() {
      var builder =
          Bulla.builder()
              .keyWrapper(StubKeyWrapper.withEquivalents("ACME-KMS"))
              .key(ConfigFixtures.withEquivalents("a", "ACME-KMS", List.of("x")));

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @Test
    void equivalents_on_an_aws_key_are_accepted() {
      var builder =
          Bulla.builder()
              .keyWrapper(StubKeyWrapper.withEquivalents("AWS-KMS-AES-256-GCM-SHA256"))
              .key(ConfigFixtures.withEquivalents("a", "AWS-KMS-AES-256-GCM-SHA256", List.of("x")));

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @Test
    void every_key_is_validated_by_its_wrapper_at_startup() {
      var stub = new StubKeyWrapper("STUB");
      var builder =
          Bulla.builder()
              .keyWrapper(stub)
              .key(key("a", "STUB", "a-kid", KeyState.ACTIVE, Optional.empty()))
              .key(key("b", "STUB", "b-kid", KeyState.DECRYPT_ONLY, Optional.empty()))
              .sealKeys("a");
      builder.build();

      assertThat(stub.validated())
          .extracting(ref -> ref.name() + "/" + ref.kid())
          .containsExactly("a/a-kid", "b/b-kid");
    }

    private static KeyConfig aws(String name, String kid, String... equivalents) {
      return new KeyConfig(
          name,
          "AWS-KMS-AES-256-GCM-SHA256",
          kid,
          KeyState.ACTIVE,
          Optional.empty(),
          List.of(equivalents),
          KeySettings.of(Map.of()));
    }

    private static BullaBuilder awsBuilder() {
      return Bulla.builder()
          .keyWrapper(StubKeyWrapper.withEquivalents("AWS-KMS-AES-256-GCM-SHA256"));
    }

    static Stream<Arguments> refusedEquivalents() {
      return Stream.of(
          Arguments.of(
              "equal to a later key's kid",
              List.of(aws("a", "east", "west"), aws("b", "west")),
              "key 'b'",
              "kid is used twice for alg AWS-KMS-AES-256-GCM-SHA256"),
          Arguments.of(
              "equal to an earlier key's kid",
              List.of(aws("b", "west"), aws("a", "east", "west")),
              "key 'a'",
              "an equivalent kid is used twice for alg AWS-KMS-AES-256-GCM-SHA256"),
          Arguments.of(
              "shared by two keys",
              List.of(aws("a", "east", "west"), aws("b", "north", "west")),
              "key 'b'",
              "an equivalent kid is used twice"),
          Arguments.of(
              "equal to its own kid",
              List.of(aws("a", "east", "east")),
              "key 'a'",
              "an equivalent kid is used twice"),
          Arguments.of(
              "listed twice",
              List.of(aws("a", "east", "west", "west")),
              "key 'a'",
              "an equivalent kid is used twice"),
          Arguments.of(
              "of 2049 bytes",
              List.of(aws("a", "east", "w".repeat(2049))),
              "key 'a'",
              "an equivalent kid is longer than 2048 bytes"));
    }

    @ParameterizedTest(name = "an equivalent {0} is refused")
    @MethodSource("refusedEquivalents")
    void equivalent_collisions_and_oversize_are_refused(
        String label, List<KeyConfig> configs, String entry, String problem) {
      var builder = awsBuilder();
      configs.forEach(builder::key);

      assertRefused(builder, entry, problem);
    }

    @Test
    void an_equivalent_of_2048_bytes_is_accepted() {
      var builder = awsBuilder().key(aws("a", "east", "w".repeat(2048)));

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @Test
    void a_wrapper_throwing_without_a_message_is_reported_as_failed_validation() {
      var wrapper =
          new StubKeyWrapper(
              "STUB",
              _ -> {
                throw new ConfigurationException(null);
              });
      var builder =
          Bulla.builder()
              .keyWrapper(wrapper)
              .key(key("x", "STUB", "x-kid", KeyState.ACTIVE, Optional.empty()));

      assertThatThrownBy(builder::build)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage("key 'x': validation failed");
    }

    @Test
    void the_same_kid_under_different_algs_is_accepted() {
      var builder =
          awsBuilder()
              .keyWrapper(new StubKeyWrapper("STUB"))
              .key(aws("a", "same"))
              .key(key("b", "STUB", "same", KeyState.ACTIVE, Optional.empty()))
              .sealKeys("a");

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @Test
    void a_wrapper_message_that_names_the_entry_is_not_prefixed_again() {
      var wrapper =
          new StubKeyWrapper(
              "STUB",
              _ -> {
                throw new ConfigurationException("key 'x': setting secret is missing");
              });
      var builder =
          Bulla.builder()
              .keyWrapper(wrapper)
              .key(key("x", "STUB", "x-kid", KeyState.ACTIVE, Optional.empty()));

      assertThatThrownBy(builder::build)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage("key 'x': setting secret is missing");
    }

    @Test
    void a_wrapper_failing_with_another_exception_is_reported_without_its_message() {
      var wrapper =
          new StubKeyWrapper(
              "STUB",
              _ -> {
                throw new IllegalStateException("LEAKED-VALUE");
              });
      var builder =
          Bulla.builder()
              .keyWrapper(wrapper)
              .key(key("x", "STUB", "x-kid", KeyState.ACTIVE, Optional.empty()));

      assertThatThrownBy(builder::build)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage("key 'x': validation failed")
          .hasNoCause();
    }

    @Test
    void a_wrapper_refusal_is_reported_with_the_entry_name() {
      var bad =
          new KeyConfig(
              "bad",
              ConfigFixtures.LOCAL_ALG,
              "bad-kid",
              KeyState.ACTIVE,
              Optional.empty(),
              List.of(),
              KeySettings.of(Map.of()));
      var builder = Bulla.builder().key(bad);

      assertRefused(builder, "key 'bad'", "missing required key setting: secret");
    }
  }

  @Nested
  class Seal_keys {

    @Test
    void two_active_keys_without_seal_keys_refused() {
      var builder = Bulla.builder().key(local("a")).key(local("b"));

      assertRefused(builder, "seal.keys", "exactly one key is ACTIVE");
    }

    @Test
    void no_active_key_without_seal_keys_refused() {
      var builder = Bulla.builder().key(decryptOnly("a"));

      assertRefused(builder, "at least one ACTIVE key to seal with");
    }

    @Test
    void the_only_active_key_is_chosen_beside_decrypt_only_keys() {
      var active = local("a");
      var bulla = Bulla.builder().key(decryptOnly("old")).key(active).build();

      assertThat(bulla.policy().sealKeys()).containsExactly(active);
    }

    @Test
    void seal_keys_keep_the_listed_order() {
      var bulla = Bulla.builder().key(local("a")).key(local("b")).sealKeys("b", "a").build();

      assertThat(bulla.policy().sealKeys()).extracting(KeyConfig::name).containsExactly("b", "a");
    }

    @Test
    void a_null_seal_key_name_is_refused() {
      var builder = Bulla.builder();

      assertThatThrownBy(() -> builder.sealKeys("a", null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("seal.keys must not contain null");
    }

    @Test
    void eight_seal_keys_accepted() {
      var builder = Bulla.builder();
      var names = new ArrayList<String>();
      for (int i = 0; i < 8; i++) {
        names.add("k" + i);
        builder.key(local("k" + i));
      }
      builder.sealKeys(names.toArray(String[]::new));

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @Test
    void nine_seal_keys_refused() {
      var builder = Bulla.builder();
      var names = new ArrayList<String>();
      for (int i = 0; i < 9; i++) {
        names.add("k" + i);
        builder.key(local("k" + i));
      }
      builder.sealKeys(names.toArray(String[]::new));

      assertRefused(builder, "seal.keys", "more than 8");
    }

    @Test
    void an_unknown_seal_key_is_refused() {
      var builder = Bulla.builder().key(local("a")).sealKeys("ghost");

      assertRefused(builder, "seal.keys", "key 'ghost'", "not a configured key");
    }

    @Test
    void a_seal_key_listed_twice_is_refused() {
      var builder = Bulla.builder().key(local("a")).sealKeys("a", "a");

      assertRefused(builder, "seal.keys", "key 'a'", "listed twice");
    }

    @Test
    void decrypt_only_key_cannot_be_sealing_key() {
      var builder = Bulla.builder().key(local("a")).key(decryptOnly("old")).sealKeys("a", "old");

      assertRefused(builder, "seal.keys", "key 'old'", "DECRYPT_ONLY");
    }

    @Test
    void a_seal_key_with_a_forbidden_kid_is_refused() {
      var builder =
          Bulla.builder().key(local("a")).key(local("b")).sealKeys("a").forbidKid("a-kid");

      assertRefused(builder, "seal.keys", "key 'a'", "forbidden");
    }

    @Test
    void the_only_active_key_being_forbidden_is_refused() {
      var builder = Bulla.builder().key(local("a")).forbidKid("a-kid");

      assertRefused(builder, "seal.keys", "key 'a'", "forbidden");
    }

    @Test
    void a_seal_key_with_a_forbidden_alg_is_refused() {
      var builder = Bulla.builder().key(local("a")).forbidAlg(ConfigFixtures.LOCAL_ALG);

      assertRefused(builder, "seal.keys", "key 'a'", "forbidden");
    }

    @Test
    void forbidding_a_sha256_service_id_leaves_its_sha384_sibling_usable() {
      var sha384 = KeyAlgs.AWS_KMS_AES_256_GCM_SHA384;
      var builder =
          Bulla.builder()
              .keyWrapper(StubKeyWrapper.hashing(sha384, SuiteHash.SHA_384))
              .key(key("cnsa", sha384, "cnsa-kid", KeyState.ACTIVE, Optional.empty()))
              .forbidAlg(KeyAlgs.AWS_KMS_AES_256_GCM_SHA256);

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @Test
    void a_forbidden_key_that_is_not_sealing_is_accepted() {
      var builder =
          Bulla.builder()
              .key(local("a"))
              .key(decryptOnly("old"))
              .forbidKid("old-kid")
              .sealKeys("a");

      assertThatCode(builder::build).doesNotThrowAnyException();
    }
  }

  @Nested
  class Seal_settings {

    @Test
    void the_seal_cipher_must_be_allowed() {
      var builder = Bulla.builder().key(local("a")).allowCipher(Ciphers.CHACHA20_POLY1305);

      assertRefused(builder, "seal.cipher", "not in allow.ciphers");
    }

    @Test
    void another_allowed_cipher_does_not_affect_sealing() {
      var builder =
          Bulla.builder()
              .key(local("a"))
              .allowCipher(Ciphers.AES_256_GCM)
              .allowCipher(Ciphers.CHACHA20_POLY1305);

      assertThatCode(builder::build).doesNotThrowAnyException();
    }
  }

  @Nested
  class Signatures {

    @Test
    void required_seal_key_without_any_signer_refused() {
      var builder = Bulla.builder().key(required("a"));

      assertRefused(builder, "key 'a'", "requires signatures", "no signer identity");
    }

    @Test
    void required_seal_key_with_a_signer_and_no_seal_signer_builds() {
      var builder = Bulla.builder().deployment("prod").key(required("a")).signer(api());

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @Test
    void mlkem_defaults_to_required() {
      var builder = Bulla.builder().key(kemKey(Optional.empty()));

      assertRefused(builder, "key 'kem'", "requires signatures", "no signer identity");
    }

    @Test
    void mlkem_default_is_visible_in_the_policy() {
      var kem = kemKey(Optional.empty());
      var policy =
          Bulla.builder()
              .deployment("prod")
              .key(kem)
              .signer(api())
              .sealSigner("api")
              .build()
              .policy();

      assertThat(policy.signaturesFor(kem)).isEqualTo(SignaturePolicy.REQUIRED);
    }

    @Test
    void an_add_on_public_key_wrapper_defaults_to_required() {
      var builder =
          Bulla.builder()
              .keyWrapper(StubKeyWrapper.publicKey(ADD_ON_KEM))
              .key(key("frodo", ADD_ON_KEM, "frodo-kid", KeyState.ACTIVE, Optional.empty()));

      assertRefused(builder, "key 'frodo'", "requires signatures", "no signer identity");
    }

    @Test
    void an_add_on_public_key_default_is_visible_in_the_policy() {
      var frodo = key("frodo", ADD_ON_KEM, "frodo-kid", KeyState.ACTIVE, Optional.empty());
      var policy =
          Bulla.builder()
              .keyWrapper(StubKeyWrapper.publicKey(ADD_ON_KEM))
              .deployment("prod")
              .key(frodo)
              .signer(api())
              .sealSigner("api")
              .build()
              .policy();

      assertThat(policy.signaturesFor(frodo)).isEqualTo(SignaturePolicy.REQUIRED);
    }

    @Test
    void a_local_key_defaults_to_optional_and_needs_no_signer() {
      var local = local("a");
      var policy = Bulla.builder().key(local).build().policy();

      assertThat(policy.signaturesFor(local)).isEqualTo(SignaturePolicy.OPTIONAL);
    }

    @Test
    void a_required_key_that_is_not_sealing_needs_no_signer() {
      var builder = Bulla.builder().key(local("a")).key(required("strict")).sealKeys("a");

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @Test
    void an_unknown_seal_signer_is_refused() {
      var builder = Bulla.builder().key(local("a")).sealSigner("ghost");

      assertRefused(builder, "seal.signer", "'ghost'", "not a configured signer");
    }

    @Test
    void an_unknown_seal_signer_is_refused_among_signers_and_verifiers() {
      var builder =
          Bulla.builder()
              .deployment("prod")
              .key(local("a"))
              .signer(ConfigFixtures.signer("api", "api-2026", "ML-DSA-65", dsa65))
              .verifier(ConfigFixtures.verifyOnly("partner", "partner-2026", "ML-DSA-44", dsa44))
              .sealSigner("ghost");

      assertRefused(builder, "seal.signer", "'ghost'", "not a configured signer");
    }

    @Test
    void a_signed_deployment_builds_with_a_required_key() {
      var builder =
          Bulla.builder().deployment("prod").key(required("a")).signer(api()).sealSigner("api");

      assertThatCode(builder::build).doesNotThrowAnyException();
    }
  }

  @Nested
  class Identities {

    @Test
    void deployment_required_when_signers_present() {
      var builder = Bulla.builder().key(local("a")).signer(api());

      assertRefused(builder, "deployment must be set when signers or verifiers are configured");
    }

    @Test
    void deployment_required_when_only_verifiers_are_present() {
      var builder =
          Bulla.builder()
              .key(local("a"))
              .verifier(verifyOnly("partner", "partner-sid", "ML-DSA-65", dsa65));

      assertRefused(builder, "deployment must be set when signers or verifiers are configured");
    }

    @Test
    void a_blank_deployment_counts_as_missing() {
      var builder = Bulla.builder().key(local("a")).signer(api()).deployment("  ");

      assertRefused(builder, "deployment", "signers or verifiers");
    }

    @Test
    void a_signer_with_earlier_keys_signs_with_its_one_private_key_and_trusts_them_all() {
      var vault =
          Identity.of(
              "vault",
              verifyingKey("vault-2025", "ML-DSA-44", dsa44),
              signingKey("vault-2026", "ML-DSA-65", dsa65));
      var policy =
          Bulla.builder()
              .deployment("prod")
              .key(local("a"))
              .signer(vault)
              .sealSigner("vault")
              .build()
              .policy();

      assertThat(policy.sealSigner()).get().extracting(TrustedSigner::sid).isEqualTo("vault-2026");
      assertThat(policy.signingKeyOf("vault"))
          .get()
          .extracting(TrustedSigner::sid)
          .isEqualTo("vault-2026");
      var earlier = policy.trustedSigner("vault-2025").orElseThrow();
      assertThat(earlier.identity()).isEqualTo("vault");
      assertThat(earlier.signerIdentity()).isTrue();
      assertThat(earlier.signingKey()).isFalse();
      assertThat(policy.identityOf("vault-2025")).contains("vault");
    }

    @Test
    void the_default_signer_is_found_among_other_signers_and_verifiers() {
      var partner = ConfigFixtures.verifyOnly("partner", "partner-2026", "ML-DSA-44", dsa44);
      var api = ConfigFixtures.signer("api", "api-2026", "ML-DSA-44", dsa44);
      var vault = ConfigFixtures.signer("vault", "vault-2026", "ML-DSA-65", dsa65);
      var policy =
          Bulla.builder()
              .deployment("prod")
              .key(local("a"))
              .verifier(partner)
              .signer(api)
              .signer(vault)
              .sealSigner("vault")
              .build()
              .policy();

      assertThat(policy.sealSigner()).get().extracting(TrustedSigner::sid).isEqualTo("vault-2026");
    }

    @Test
    void a_signer_with_no_signing_key_is_refused_naming_its_sids() {
      var vault =
          Identity.of(
              "vault",
              verifyingKey("vault-2025", "ML-DSA-44", dsa44),
              verifyingKey("vault-2026", "ML-DSA-65", dsa65));
      var builder = Bulla.builder().deployment("prod").key(local("a")).signer(vault);

      assertRefused(
          builder,
          "signer 'vault': exactly one key must have private-key or private-key-ref, but none of"
              + " sids 'vault-2025', 'vault-2026' has");
    }

    @Test
    void a_signer_with_two_signing_keys_is_refused_naming_them() {
      var vault =
          Identity.of(
              "vault",
              signingKey("vault-2025", "ML-DSA-65", dsa65Other),
              verifyingKey("vault-2024", "ML-DSA-44", dsa44),
              IdentityKey.held("vault-2026", "ML-DSA-65", rawPublic(dsa65), "local:vault"));
      var builder = Bulla.builder().deployment("prod").key(local("a")).signer(vault);

      assertRefused(
          builder,
          "signer 'vault': exactly one key must have private-key or private-key-ref; sids"
              + " 'vault-2025', 'vault-2026' all have");
    }

    @Test
    void a_verifier_key_with_a_private_key_is_refused() {
      var partner = signer("partner", "partner-sid", "ML-DSA-65", dsa65);
      var builder = Bulla.builder().deployment("prod").key(local("a")).verifier(partner);

      assertRefused(
          builder,
          "verifier 'partner': key 'partner-sid' has private-key or private-key-ref; verifiers"
              + " take public keys only");
    }

    @Test
    void a_verifier_key_with_a_private_key_ref_is_refused() {
      var partner =
          Identity.of(
              "partner",
              IdentityKey.held("partner-sid", "ML-DSA-65", rawPublic(dsa65), "local:partner"));
      var builder = Bulla.builder().deployment("prod").key(local("a")).verifier(partner);

      assertRefused(builder, "verifier 'partner': key 'partner-sid' has private-key");
    }

    @Test
    void a_name_used_by_a_signer_and_a_verifier_is_refused() {
      var builder =
          Bulla.builder()
              .deployment("prod")
              .key(local("a"))
              .signer(api())
              .verifier(verifyOnly("api", "other-sid", "ML-DSA-44", dsa44));

      assertRefused(
          builder,
          "verifier 'api': the name is used twice; an identity name appears once across signers"
              + " and verifiers");
    }

    @Test
    void two_verifiers_with_one_name_are_refused() {
      var builder =
          Bulla.builder()
              .deployment("prod")
              .key(local("a"))
              .verifier(verifyOnly("partner", "p1", "ML-DSA-44", dsa44))
              .verifier(verifyOnly("partner", "p2", "ML-DSA-65", dsa65));

      assertRefused(builder, "verifier 'partner': the name is used twice");
    }

    @Test
    void a_sid_shared_by_two_identities_is_refused_naming_both() {
      var builder =
          Bulla.builder()
              .deployment("prod")
              .key(local("a"))
              .signer(api())
              .verifier(verifyOnly("partner", "api-sid", "ML-DSA-65", dsa65Other));

      assertRefused(
          builder,
          "verifier 'partner': sid 'api-sid' is used twice, also by identity 'api'; a sid belongs"
              + " to one identity");
    }

    @Test
    void a_sid_repeated_within_one_identity_is_refused() {
      var vault =
          Identity.of(
              "vault",
              signingKey("vault-sid", "ML-DSA-65", dsa65),
              verifyingKey("vault-sid", "ML-DSA-44", dsa44));
      var builder = Bulla.builder().deployment("prod").key(local("a")).signer(vault);

      assertRefused(
          builder, "signer 'vault': sid 'vault-sid' is used twice; a sid belongs to one identity");
    }

    @Test
    void a_signer_whose_signing_key_alg_is_forbidden_is_refused() {
      var builder =
          Bulla.builder()
              .deployment("prod")
              .key(local("a"))
              .signer(api())
              .sealSigner("api")
              .forbidAlg("ML-DSA-65");

      assertRefused(
          builder, "signer 'api': signing key 'api-sid' uses alg ML-DSA-65, which is forbidden");
    }

    @Test
    void a_signer_that_does_not_seal_is_refused_too_when_its_signing_alg_is_forbidden() {
      var builder =
          Bulla.builder().deployment("prod").key(local("a")).signer(api()).forbidAlg("ML-DSA-65");

      assertRefused(builder, "signer 'api': signing key 'api-sid'", "forbidden");
    }

    @Test
    void an_earlier_key_under_a_forbidden_alg_is_allowed_and_not_trusted() {
      var vault =
          Identity.of(
              "vault",
              signingKey("vault-2026", "ML-DSA-65", dsa65),
              verifyingKey("vault-2025", "ML-DSA-44", dsa44));
      var policy =
          Bulla.builder()
              .deployment("prod")
              .key(local("a"))
              .signer(vault)
              .sealSigner("vault")
              .forbidAlg("ML-DSA-44")
              .build()
              .policy();

      assertThat(policy.trustedSigner("vault-2025")).isEmpty();
      assertThat(policy.sealSigner()).get().extracting(TrustedSigner::sid).isEqualTo("vault-2026");
    }

    @Test
    void the_seal_signer_names_a_signer_identity() {
      var builder =
          Bulla.builder()
              .deployment("prod")
              .key(local("a"))
              .verifier(verifyOnly("reader", "reader-sid", "ML-DSA-65", dsa65))
              .sealSigner("reader");

      assertRefused(
          builder, "seal.signer: 'reader' is a verifier; only an identity under signers signs");
    }

    @Test
    void a_verifier_trusts_every_key_and_signs_nothing() {
      var partner =
          Identity.of(
              "partner",
              verifyingKey("partner-2026", "ML-DSA-65", dsa65),
              verifyingKey("partner-2025", "ML-DSA-44", dsa44));
      var policy =
          Bulla.builder().deployment("prod").key(local("a")).verifier(partner).build().policy();

      assertThat(policy.trustedSigner("partner-2025"))
          .get()
          .extracting(TrustedSigner::signerIdentity)
          .isEqualTo(false);
      assertThat(policy.identityOf("partner-2026")).contains("partner");
      assertThat(policy.signingKeyOf("partner")).isEmpty();
    }
  }

  @Nested
  class Signers {

    @Test
    void a_deployment_of_255_bytes_is_accepted() {
      var builder = Bulla.builder().key(local("a")).deployment("d".repeat(255));

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @Test
    void a_deployment_of_256_bytes_is_refused() {
      var builder = Bulla.builder().key(local("a")).deployment("d".repeat(256));

      assertRefused(builder, "deployment", "255 bytes");
    }

    @Test
    void a_sid_of_255_bytes_is_accepted() {
      var signer = signer("api", "s".repeat(255), "ML-DSA-65", dsa65);
      var builder = Bulla.builder().deployment("prod").key(local("a")).signer(signer);

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @Test
    void a_sid_of_256_bytes_is_refused() {
      var signer = signer("api", "s".repeat(256), "ML-DSA-65", dsa65);
      var builder = Bulla.builder().deployment("prod").key(local("a")).signer(signer);

      assertRefused(builder, "signer 'api'", "sid is longer than 255 bytes");
    }

    @Test
    void sid_length_counts_utf8_bytes_not_characters() {
      var signer = signer("api", "\u00E9".repeat(128), "ML-DSA-65", dsa65);
      var builder = Bulla.builder().deployment("prod").key(local("a")).signer(signer);

      assertRefused(builder, "signer 'api'", "sid is longer than 255 bytes");
    }

    @Test
    void a_signer_name_of_255_bytes_is_accepted() {
      var signer = signer("n".repeat(255), "api-sid", "ML-DSA-65", dsa65);
      var builder = Bulla.builder().deployment("prod").key(local("a")).signer(signer);

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @Test
    void a_signer_name_of_256_bytes_is_refused() {
      var signer = signer("n".repeat(256), "api-sid", "ML-DSA-65", dsa65);
      var builder = Bulla.builder().deployment("prod").key(local("a")).signer(signer);

      assertRefused(builder, "signer name is longer than 255 bytes");
    }

    @Test
    void a_verifier_name_of_256_bytes_is_refused() {
      var verifier = verifyOnly("n".repeat(256), "api-sid", "ML-DSA-65", dsa65);
      var builder = Bulla.builder().deployment("prod").key(local("a")).verifier(verifier);

      assertRefused(builder, "verifier name is longer than 255 bytes");
    }

    @Test
    void duplicate_signer_names_refused() {
      var builder =
          Bulla.builder()
              .deployment("prod")
              .key(local("a"))
              .signer(api())
              .signer(signer("api", "other-sid", "ML-DSA-65", dsa65));

      assertRefused(builder, "signer 'api'", "name is used twice");
    }

    @ParameterizedTest
    @ValueSource(strings = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
    void keys_of_each_parameter_set_are_accepted_for_that_set(String alg) {
      var pair = pair(alg);
      var builder =
          Bulla.builder()
              .deployment("prod")
              .key(local("a"))
              .signer(signer("api", "api-sid", alg, pair));

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @Test
    void a_verifier_is_accepted() {
      var builder =
          Bulla.builder()
              .deployment("prod")
              .key(local("a"))
              .verifier(verifyOnly("reader", "reader-sid", "ML-DSA-65", dsa65));

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @Test
    void a_public_key_of_another_parameter_set_is_refused() {
      var builder =
          Bulla.builder()
              .deployment("prod")
              .key(local("a"))
              .verifier(verifyOnly("reader", "reader-sid", "ML-DSA-87", dsa44));

      assertRefused(builder, "verifier 'reader': key 'reader-sid':", "public-key", "ML-DSA-87");
    }

    @Test
    void a_seed_from_another_parameter_set_does_not_match() {
      var mixed =
          Identity.of(
              "api",
              new IdentityKey(
                  "api-sid",
                  "ML-DSA-65",
                  rawPublic(dsa65),
                  Optional.of(seed(dsa87)),
                  Optional.empty()));
      var builder = Bulla.builder().deployment("prod").key(local("a")).signer(mixed);

      assertRefused(builder, "signer 'api'", "private-key does not match public-key");
    }

    @Test
    void a_private_key_from_another_pair_is_refused() {
      var mismatched =
          Identity.of(
              "api",
              new IdentityKey(
                  "api-sid",
                  "ML-DSA-65",
                  rawPublic(dsa65),
                  Optional.of(seed(dsa65Other)),
                  Optional.empty()));
      var builder = Bulla.builder().deployment("prod").key(local("a")).signer(mismatched);

      assertRefused(builder, "signer 'api'", "private-key does not match public-key");
    }
  }

  @Nested
  class Warnings {

    private final List<String> warnings = new ArrayList<>();

    private final System.Logger logger =
        new System.Logger() {
          @Override
          public String getName() {
            return "capture";
          }

          @Override
          public boolean isLoggable(Level level) {
            return true;
          }

          @Override
          public void log(Level level, ResourceBundle bundle, String msg, Throwable thrown) {
            warnings.add(level + " " + msg);
          }

          @Override
          public void log(Level level, ResourceBundle bundle, String format, Object... params) {
            warnings.add(level + " " + format);
          }
        };

    private BullaBuilder builder() {
      return new BullaBuilder(logger);
    }

    @Test
    void mlkem_set_to_optional_logs_a_warning_naming_the_key() {
      builder().key(kemKey(Optional.of(SignaturePolicy.OPTIONAL))).build();

      assertThat(warnings)
          .singleElement()
          .asString()
          .startsWith("WARNING ")
          .contains("key 'kem'", "OPTIONAL", "plant data");
    }

    @Test
    void mlkem_left_at_its_required_default_logs_nothing() {
      builder()
          .deployment("prod")
          .key(kemKey(Optional.empty()))
          .signer(api())
          .sealSigner("api")
          .build();

      assertThat(warnings).isEmpty();
    }

    @Test
    void an_add_on_public_key_wrapper_set_to_optional_logs_a_warning_naming_the_key() {
      builder()
          .keyWrapper(StubKeyWrapper.publicKey(ADD_ON_KEM))
          .key(
              key(
                  "frodo",
                  ADD_ON_KEM,
                  "frodo-kid",
                  KeyState.ACTIVE,
                  Optional.of(SignaturePolicy.OPTIONAL)))
          .build();

      assertThat(warnings)
          .singleElement()
          .asString()
          .startsWith("WARNING ")
          .contains("key 'frodo'", "OPTIONAL", "plant data");
    }

    @Test
    void a_secret_key_wrapper_set_explicitly_to_optional_logs_nothing() {
      builder()
          .key(
              key(
                  "a",
                  ConfigFixtures.LOCAL_ALG,
                  "a-kid",
                  KeyState.ACTIVE,
                  Optional.of(SignaturePolicy.OPTIONAL)))
          .build();

      assertThat(warnings).isEmpty();
    }

    @Test
    void a_non_mlkem_key_at_optional_logs_nothing() {
      builder().key(local("a")).build();

      assertThat(warnings).isEmpty();
    }

    @Test
    void the_public_builder_logs_through_the_system_logger_without_failing() {
      var optional = kemKey(Optional.of(SignaturePolicy.OPTIONAL));
      var builder = Bulla.builder().key(optional);

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @Test
    void nothing_is_logged_when_the_build_fails_validation() {
      var optional = kemKey(Optional.of(SignaturePolicy.OPTIONAL));
      var builder = builder().key(optional).key(optional);

      assertRefused(builder, "key 'kem'", "name is used twice");
      assertThat(warnings).isEmpty();
    }
  }

  @Nested
  class Messages {

    private static final String SECRET = "TOPSECRETVALUE";

    private BullaBuilder withSecretLocalKey() {
      var secretKey =
          new KeyConfig(
              "leaky",
              ConfigFixtures.LOCAL_ALG,
              "kid-" + SECRET,
              KeyState.ACTIVE,
              Optional.empty(),
              List.of(),
              KeySettings.of(
                  Map.of(
                      "secret",
                      SECRET,
                      "extra",
                      Base64.getEncoder().encodeToString(SECRET.getBytes()))));
      return Bulla.builder().key(secretKey);
    }

    private BullaBuilder withSecretInvalidBase64() {
      var secretKey =
          new KeyConfig(
              "leaky",
              ConfigFixtures.LOCAL_ALG,
              "leaky-kid",
              KeyState.ACTIVE,
              Optional.empty(),
              List.of(),
              KeySettings.of(Map.of("secret", SECRET)));
      return Bulla.builder().key(secretKey);
    }

    private BullaBuilder withSecretKidTooLong() {
      var kid = SECRET.repeat(200);
      return Bulla.builder()
          .key(key("a", ConfigFixtures.LOCAL_ALG, kid, KeyState.ACTIVE, Optional.empty()));
    }

    private BullaBuilder withSecretDuplicateKid() {
      return Bulla.builder()
          .key(
              key(
                  "a",
                  ConfigFixtures.LOCAL_ALG,
                  "kid-" + SECRET,
                  KeyState.ACTIVE,
                  Optional.empty()))
          .key(
              key(
                  "b",
                  ConfigFixtures.LOCAL_ALG,
                  "kid-" + SECRET,
                  KeyState.ACTIVE,
                  Optional.empty()));
    }

    private BullaBuilder withSecretSid() {
      return Bulla.builder()
          .deployment("prod")
          .key(local("a"))
          .signer(signer("api", SECRET.repeat(100), "ML-DSA-65", dsa65));
    }

    private BullaBuilder withSecretEquivalent() {
      return Bulla.builder()
          .key(
              new KeyConfig(
                  "a",
                  ConfigFixtures.LOCAL_ALG,
                  "a-kid",
                  KeyState.ACTIVE,
                  Optional.empty(),
                  List.of("arn-" + SECRET),
                  KeySettings.of(Map.of("secret", ConfigFixtures.secret()))));
    }

    private BullaBuilder withSecretDeployment() {
      return Bulla.builder().key(local("a")).deployment(SECRET.repeat(100));
    }

    @Test
    void error_messages_name_the_setting_and_not_values() {
      var builders =
          List.of(
              withSecretLocalKey(),
              withSecretInvalidBase64(),
              withSecretKidTooLong(),
              withSecretDuplicateKid(),
              withSecretSid(),
              withSecretEquivalent(),
              withSecretDeployment());
      var messages = new ArrayList<String>();
      for (BullaBuilder builder : builders) {
        var thrown = catchThrowable(builder::build);
        assertThat(thrown).isExactlyInstanceOf(ConfigurationException.class);
        messages.add(thrown.getMessage());
      }

      assertThat(messages).hasSize(builders.size()).noneMatch(m -> m.contains(SECRET));
      assertThat(messages.getFirst()).contains("key 'leaky'");
    }
  }

  @Nested
  class Forbid_lists {

    @Test
    void a_cipher_id_in_forbid_algs_is_refused() {
      var builder = Bulla.builder().key(local("a")).forbidAlg(Ciphers.CHACHA20_POLY1305);

      assertThatThrownBy(builder::build)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage(
              "forbid.algs: ChaCha20-Poly1305-SHA256 is a data cipher id;"
                  + " leave it out of allow.ciphers instead");
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          "ml-kem-768-sha256",
          "Ml-Dsa-44",
          "aws-kms-aes-256-gcm-sha256",
          "chacha20-poly1305-sha256"
        })
    void an_alg_that_differs_only_in_case_is_refused(String id) {
      var builder = Bulla.builder().key(local("a")).forbidAlg(id);

      assertRefused(builder, "forbid.algs: " + id, "differs only in case");
    }

    @Test
    void unknown_ids_stay_legal() {
      var builder = Bulla.builder().key(local("a")).forbidAlg("FUTURE-KEM-1");

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @Test
    void known_ids_in_the_right_list_are_accepted() {
      var builder =
          Bulla.builder()
              .key(local("a"))
              .forbidAlg("ML-KEM-768-SHA256")
              .forbidAlg("OPENBAO-AES-256-GCM-SHA256");

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          "",
          " ",
          "LOCAL-HKDF-SHA256\u200B",
          "arn:aws:kms:us-east-1:111122223333:key/1234abcd",
          "ML-KEM-768-SHA256,ML-KEM-1024-SHA256",
          "it's",
          "A2345678901234567890123456789012345678901234567890123456789012345"
        })
    void an_entry_that_is_not_an_id_is_refused_without_its_value(String id) {
      var algs = Bulla.builder().key(local("a")).forbidAlg(id);

      assertThatThrownBy(algs::build)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage("forbid.algs: an alg is not 1 to 64 characters of [A-Za-z0-9._+-]");
    }

    @Test
    void an_id_of_64_characters_of_every_allowed_kind_is_accepted() {
      var id = "Az09._+-".repeat(8);
      var builder = Bulla.builder().key(local("a")).forbidAlg(id);

      assertThatCode(builder::build).doesNotThrowAnyException();
    }
  }

  @Nested
  class Identifier_characters {

    private static final String NOT_ALLOWED = Identifiers.NOT_PRINTABLE;

    static Stream<Arguments> unsafeCharacters() {
      return Stream.of(
          Arguments.of("space", " "),
          Arguments.of("tab", "\t"),
          Arguments.of("line feed", "\n"),
          Arguments.of("carriage return", "\r"),
          Arguments.of("NUL", "\u0000"),
          Arguments.of("DEL", "\u007F"),
          Arguments.of("next line", "\u0085"),
          Arguments.of("no-break space", "\u00A0"),
          Arguments.of("ideographic space", "\u3000"),
          Arguments.of("line separator", "\u2028"),
          Arguments.of("paragraph separator", "\u2029"),
          Arguments.of("zero-width space", "\u200B"),
          Arguments.of("right-to-left override", "\u202E"),
          Arguments.of("byte order mark", "\uFEFF"),
          Arguments.of("supplementary format character", "\uDB40\uDC01"),
          Arguments.of("lone high surrogate", "\uD800"),
          Arguments.of("lone low surrogate", "\uDC00"),
          Arguments.of("unassigned code point", "\u0378"),
          Arguments.of("private-use code point", "\uE000"),
          Arguments.of("supplementary private-use code point", "\uDB80\uDC00"));
    }

    /** The exact message proves the offending value is not echoed. */
    private static void assertRefusedExactly(BullaBuilder builder, String message) {
      assertThatThrownBy(builder::build)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage(message)
          .hasNoCause();
    }

    private static KeyConfig localWithKid(String kid) {
      return key("a", ConfigFixtures.LOCAL_ALG, kid, KeyState.ACTIVE, Optional.empty());
    }

    private static KeyConfig awsWithEquivalent(String equivalent) {
      return new KeyConfig(
          "a",
          "AWS-KMS-AES-256-GCM-SHA256",
          "east",
          KeyState.ACTIVE,
          Optional.empty(),
          List.of(equivalent),
          KeySettings.of(Map.of()));
    }

    private static Identity signerWithSid(String sid) {
      return signer("api", sid, "ML-DSA-65", dsa65);
    }

    @ParameterizedTest(name = "a kid with a {0} is refused")
    @MethodSource("unsafeCharacters")
    void a_kid_with_an_unsafe_character_is_refused(String label, String bad) {
      var builder = Bulla.builder().key(localWithKid("a" + bad + "kid"));

      assertRefusedExactly(builder, "key 'a': kid " + NOT_ALLOWED);
    }

    @ParameterizedTest(name = "an equivalent with a {0} is refused")
    @MethodSource("unsafeCharacters")
    void an_equivalent_with_an_unsafe_character_is_refused(String label, String bad) {
      var builder =
          Bulla.builder()
              .keyWrapper(StubKeyWrapper.withEquivalents("AWS-KMS-AES-256-GCM-SHA256"))
              .key(awsWithEquivalent("we" + bad + "st"));

      assertRefusedExactly(builder, "key 'a': an equivalent kid " + NOT_ALLOWED);
    }

    @ParameterizedTest(name = "a sid with a {0} is refused")
    @MethodSource("unsafeCharacters")
    void a_sid_with_an_unsafe_character_is_refused(String label, String bad) {
      var builder =
          Bulla.builder().deployment("prod").key(local("a")).signer(signerWithSid("api" + bad));

      assertRefusedExactly(builder, "signer 'api': sid " + NOT_ALLOWED);
    }

    @ParameterizedTest(name = "a key name with a {0} is refused")
    @MethodSource("unsafeCharacters")
    void a_key_name_with_an_unsafe_character_is_refused(String label, String bad) {
      var builder =
          Bulla.builder()
              .key(
                  key(
                      "a" + bad,
                      ConfigFixtures.LOCAL_ALG,
                      "a-kid",
                      KeyState.ACTIVE,
                      Optional.empty()));

      assertRefusedExactly(builder, "a key name " + NOT_ALLOWED);
    }

    @ParameterizedTest(name = "a signer name with a {0} is refused")
    @MethodSource("unsafeCharacters")
    void a_signer_name_with_an_unsafe_character_is_refused(String label, String bad) {
      var signer = signer("api" + bad, "api-sid", "ML-DSA-65", dsa65);
      var builder = Bulla.builder().deployment("prod").key(local("a")).signer(signer);

      assertRefusedExactly(builder, "a signer name " + NOT_ALLOWED);
    }

    @ParameterizedTest(name = "a forbidden kid with a {0} is refused")
    @MethodSource("unsafeCharacters")
    void a_forbidden_kid_with_an_unsafe_character_is_refused(String label, String bad) {
      var builder = Bulla.builder().key(local("a")).forbidKid("old" + bad + "kid");

      assertRefusedExactly(builder, "forbid.keys: a kid " + NOT_ALLOWED);
    }

    @Test
    void forbidding_unknown_printable_ids_is_accepted() {
      var builder = Bulla.builder().key(local("a")).forbidKid("gone=kid");

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @ParameterizedTest(name = "\"{0}\"")
    @ValueSource(
        strings = {
          "a=b",
          "key=1/v=2",
          "cl\u00E9-\u00FC",
          "arn:aws:kms:us-east-1:1:key/x",
          "\uD83D\uDE00"
        })
    void printable_kids_including_equals_are_accepted(String kid) {
      var builder = Bulla.builder().key(localWithKid(kid));

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @ParameterizedTest(name = "\"{0}\"")
    @ValueSource(strings = {"a=b", "sid=1", "cl\u00E9-\u00FC"})
    void printable_sids_and_equivalents_including_equals_are_accepted(String id) {
      var builder =
          Bulla.builder()
              .deployment("prod")
              .keyWrapper(StubKeyWrapper.withEquivalents("AWS-KMS-AES-256-GCM-SHA256"))
              .key(awsWithEquivalent(id))
              .signer(signerWithSid(id));

      assertThatCode(builder::build).doesNotThrowAnyException();
    }
  }
}
