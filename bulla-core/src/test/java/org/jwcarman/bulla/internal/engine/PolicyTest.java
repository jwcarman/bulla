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
package org.jwcarman.bulla.internal.engine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Named.named;
import static org.jwcarman.bulla.ConfigFixtures.key;
import static org.jwcarman.bulla.ConfigFixtures.local;
import static org.jwcarman.bulla.ConfigFixtures.pair;
import static org.jwcarman.bulla.ConfigFixtures.signer;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.ConfigFixtures;
import org.jwcarman.bulla.StubKeyWrapper;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.internal.crypto.CheckedCipher;
import org.jwcarman.bulla.internal.crypto.TestCiphers;
import org.jwcarman.bulla.spi.KeyWrapper;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class PolicyTest {

  private static final Forbidden NOTHING = new Forbidden(Set.of(), Set.of());

  private static final List<CheckedCipher> BUILT_INS = List.of(TestCiphers.AES, TestCiphers.CHACHA);

  private static Policy policy(List<KeyConfig> keys, Forbidden forbidden) {
    return new Policy(
        "prod",
        SeededEngines.refs(keys),
        List.of(),
        new Seal(TestCiphers.AES, 65_536, keys.subList(0, 1), Optional.empty()),
        forbidden,
        BUILT_INS,
        ConfigFixtures::wrapper);
  }

  /** The one key of a signer identity, as its signing key. */
  private static TrustedSigner trusted(Identity identity) {
    return trusted(identity.name(), true, identity.keys().getFirst().sid(), true);
  }

  private static TrustedSigner trusted(
      String identity, boolean signerIdentity, String sid, boolean signingKey) {
    return new TrustedSigner(
        identity,
        signerIdentity,
        signingKey,
        IdentityKey.verifying(sid, "ML-DSA-65", new byte[] {1}),
        3309,
        (message, signature) -> false,
        Optional.empty());
  }

  private static KeyConfig aws(String name, String kid, List<String> equivalents) {
    return new KeyConfig(
        name,
        "AWS-KMS-AES-256-GCM-SHA256",
        kid,
        KeyState.ACTIVE,
        Optional.empty(),
        equivalents,
        local(name).settings());
  }

  @Nested
  class Matching_slots {

    @Test
    void a_key_outside_the_policy_has_no_ref() {
      var policy = policy(List.of(local("a")), NOTHING);
      var stranger = local("stranger");

      assertThatThrownBy(() -> policy.keyRef(stranger))
          .isExactlyInstanceOf(IllegalArgumentException.class)
          .hasMessage("key 'stranger' is not one of this policy's keys");
    }

    @Test
    void a_slot_matches_on_alg_and_kid() {
      var a = local("a");
      var b = local("b");
      var policy = policy(List.of(a, b), NOTHING);

      assertThat(policy.matchSlot("LOCAL-HKDF-SHA256", "b-kid")).containsSame(b);
    }

    @ParameterizedTest
    @CsvSource({
      "LOCAL-HKDF-SHA256,other-kid",
      "ML-KEM-768-SHA256,a-kid",
      "AWS-KMS-AES-256-GCM-SHA256,a-kid"
    })
    void a_slot_with_another_alg_or_kid_never_matches(String alg, String kid) {
      var policy = policy(List.of(local("a")), NOTHING);

      assertThat(policy.matchSlot(alg, kid)).isEmpty();
    }

    @Test
    void aws_equivalent_matches() {
      var key = aws("prod", "arn:east", List.of("arn:west"));
      var policy = policy(List.of(key), NOTHING);

      assertThat(policy.matchSlot("AWS-KMS-AES-256-GCM-SHA256", "arn:west")).containsSame(key);
      assertThat(policy.matchSlot("AWS-KMS-AES-256-GCM-SHA256", "arn:east")).containsSame(key);
    }

    @Test
    void an_unlisted_aws_kid_does_not_match() {
      var policy = policy(List.of(aws("prod", "arn:east", List.of("arn:west"))), NOTHING);

      assertThat(policy.matchSlot("AWS-KMS-AES-256-GCM-SHA256", "arn:north")).isEmpty();
    }

    @Test
    void equivalents_of_an_unknown_alg_never_match() {
      var key = ConfigFixtures.withEquivalents("a", "GONE-ALG", List.of("x"));
      var policy = policy(List.of(key), NOTHING);

      assertThat(policy.matchSlot("GONE-ALG", "x")).isEmpty();
    }

    @Test
    void equivalents_of_a_non_aws_key_never_match() {
      var key = ConfigFixtures.withEquivalents("a", ConfigFixtures.LOCAL_ALG, List.of("x"));
      var policy = policy(List.of(key), NOTHING);

      assertThat(policy.matchSlot(ConfigFixtures.LOCAL_ALG, "x")).isEmpty();
    }

    @Test
    void forbidden_kid_never_matches() {
      var policy =
          policy(List.of(local("a"), local("b")), new Forbidden(Set.of("a-kid"), Set.of()));

      assertThat(policy.matchSlot("LOCAL-HKDF-SHA256", "a-kid")).isEmpty();
      assertThat(policy.matchSlot("LOCAL-HKDF-SHA256", "b-kid")).isPresent();
    }

    @Test
    void a_forbidden_equivalent_kid_never_matches() {
      var policy =
          policy(
              List.of(aws("prod", "arn:east", List.of("arn:west"))),
              new Forbidden(Set.of("arn:west"), Set.of()));

      assertThat(policy.matchSlot("AWS-KMS-AES-256-GCM-SHA256", "arn:west")).isEmpty();
      assertThat(policy.matchSlot("AWS-KMS-AES-256-GCM-SHA256", "arn:east")).isPresent();
    }

    @Test
    void forbidding_the_primary_kid_blocks_its_equivalents_too() {
      var policy =
          policy(
              List.of(aws("prod", "arn:east", List.of("arn:west"))),
              new Forbidden(Set.of("arn:east"), Set.of()));

      assertThat(policy.matchSlot("AWS-KMS-AES-256-GCM-SHA256", "arn:west")).isEmpty();
    }

    @Test
    void forbidden_alg_never_matches() {
      var policy =
          policy(List.of(local("a")), new Forbidden(Set.of(), Set.of("LOCAL-HKDF-SHA256")));

      assertThat(policy.matchSlot("LOCAL-HKDF-SHA256", "a-kid")).isEmpty();
    }
  }

  @Nested
  class Signers_and_ciphers {

    private final TrustedSigner api =
        trusted(signer("api", "api-sid", "ML-DSA-65", pair("ML-DSA-65")));

    private Policy withSigner(Forbidden forbidden) {
      var keys = List.of(local("a"));
      return new Policy(
          "prod",
          SeededEngines.refs(keys),
          List.of(api),
          new Seal(TestCiphers.AES, 65_536, keys, Optional.of(api)),
          forbidden,
          BUILT_INS,
          ConfigFixtures::wrapper);
    }

    @Test
    void a_configured_signer_is_trusted_by_sid() {
      assertThat(withSigner(NOTHING).trustedSigner("api-sid")).containsSame(api);
    }

    @Test
    void an_unknown_sid_is_not_trusted() {
      assertThat(withSigner(NOTHING).trustedSigner("stranger")).isEmpty();
    }

    @Test
    void the_signing_key_of_a_signer_identity_is_found_by_its_name() {
      var current = trusted("vault", true, "vault-2026", true);
      var earlier = trusted("vault", true, "vault-2025", false);
      var partner = trusted("pricing", false, "pricing-2026", false);
      var policy = withKeys(List.of(earlier, current, partner));

      assertThat(policy.signingKeyOf("vault")).containsSame(current);
    }

    @Test
    void a_verifier_identity_has_no_signing_key() {
      var partner = trusted("pricing", false, "pricing-2026", false);
      var policy = withKeys(List.of(api, partner));

      assertThat(policy.signingKeyOf("pricing")).isEmpty();
      assertThat(policy.signingKeyOf("stranger")).isEmpty();
    }

    @Test
    void every_sid_resolves_to_the_identity_that_owns_it() {
      var current = trusted("vault", true, "vault-2026", true);
      var earlier = trusted("vault", true, "vault-2025", false);
      var partner = trusted("pricing", false, "pricing-2026", false);
      var policy = withKeys(List.of(current, earlier, partner));

      assertThat(policy.identityOf("vault-2026")).contains("vault");
      assertThat(policy.identityOf("vault-2025")).contains("vault");
      assertThat(policy.identityOf("pricing-2026")).contains("pricing");
      assertThat(policy.identityOf("stranger")).isEmpty();
    }

    private Policy withKeys(List<TrustedSigner> trusted) {
      var keys = List.of(local("a"));
      return new Policy(
          "prod",
          SeededEngines.refs(keys),
          trusted,
          new Seal(TestCiphers.AES, 65_536, keys, Optional.empty()),
          NOTHING,
          BUILT_INS,
          ConfigFixtures::wrapper);
    }

    @Test
    void a_signer_with_a_forbidden_alg_is_not_trusted() {
      var policy = withSigner(new Forbidden(Set.of(), Set.of("ML-DSA-65")));

      assertThat(policy.trustedSigner("api-sid")).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"AES-256-GCM-SHA256", "ChaCha20-Poly1305-SHA256"})
    void every_enabled_cipher_is_usable(String id) {
      assertThat(withSigner(NOTHING).cipher(id)).containsSame(TestCiphers.of(id));
    }

    @Test
    void a_cipher_that_is_not_enabled_is_not_usable() {
      assertThat(withSigner(NOTHING).cipher("XChaCha20-Poly1305")).isEmpty();
    }
  }

  @Nested
  class Accessors {

    @Test
    void the_seal_settings_are_exposed() {
      var a = local("a");
      var signer = trusted(signer("api", "api-sid", "ML-DSA-44", pair("ML-DSA-44")));
      var policy =
          new Policy(
              "prod",
              SeededEngines.refs(List.of(a)),
              List.of(signer),
              new Seal(TestCiphers.CHACHA, 8192, List.of(a), Optional.of(signer)),
              NOTHING,
              BUILT_INS,
              ConfigFixtures::wrapper);

      assertThat(policy.deployment()).isEqualTo("prod");
      assertThat(policy.sealCipher()).isSameAs(TestCiphers.CHACHA);
      assertThat(policy.frameSize()).isEqualTo(8192);
      assertThat(policy.sealKeys()).containsExactly(a);
      assertThat(policy.sealSigner()).containsSame(signer);
    }

    @Test
    void the_policy_does_not_change_when_the_caller_lists_do() {
      var keys = new ArrayList<>(List.of(local("a")));
      var policy = policy(keys, NOTHING);
      keys.clear();

      assertThat(policy.matchSlot("LOCAL-HKDF-SHA256", "a-kid")).isPresent();
    }
  }

  @Nested
  class Signature_policy {

    @Test
    void mlkem_keys_default_to_required() {
      var key = key("kem", "ML-KEM-1024-SHA256", "kem-kid", KeyState.ACTIVE, Optional.empty());

      assertThat(policy(List.of(key), NOTHING).signaturesFor(key))
          .isEqualTo(SignaturePolicy.REQUIRED);
    }

    @Test
    void other_keys_default_to_optional() {
      var key = aws("prod", "arn", List.of());

      assertThat(policy(List.of(key), NOTHING).signaturesFor(key))
          .isEqualTo(SignaturePolicy.OPTIONAL);
    }

    @Test
    void an_add_on_public_key_wrapper_defaults_to_required() {
      var key = key("frodo", "FRODO-KEM-1344", "frodo-kid", KeyState.ACTIVE, Optional.empty());
      KeyWrapper wrapper = StubKeyWrapper.publicKey("FRODO-KEM-1344");

      assertThat(Policy.signatures(key, wrapper)).isEqualTo(SignaturePolicy.REQUIRED);
    }

    @Test
    void an_add_on_secret_key_wrapper_defaults_to_optional() {
      var key = key("vault", "ACME-VAULT", "vault-kid", KeyState.ACTIVE, Optional.empty());
      KeyWrapper wrapper = new StubKeyWrapper("ACME-VAULT");

      assertThat(Policy.signatures(key, wrapper)).isEqualTo(SignaturePolicy.OPTIONAL);
    }

    @Test
    void a_key_with_no_wrapper_fails_closed_to_required() {
      var key = key("gone", "GONE-ALG", "gone-kid", KeyState.ACTIVE, Optional.empty());

      assertThat(policy(List.of(key), NOTHING).signaturesFor(key))
          .isEqualTo(SignaturePolicy.REQUIRED);
    }

    @ParameterizedTest
    @EnumSource(SignaturePolicy.class)
    void an_explicit_setting_wins_over_the_default(SignaturePolicy explicit) {
      var key = key("kem", "ML-KEM-768-SHA256", "kem-kid", KeyState.ACTIVE, Optional.of(explicit));

      assertThat(policy(List.of(key), NOTHING).signaturesFor(key)).isEqualTo(explicit);
    }
  }

  @Nested
  class Forbidden_slots {

    private final Policy policy =
        policy(
            List.of(local("a"), aws("prod", "arn:east", List.of("arn:west"))),
            new Forbidden(Set.of("x-kid", "arn:east"), Set.of("ML-KEM-768-SHA256")));

    @ParameterizedTest
    @CsvSource({
      "ML-KEM-768-SHA256,any-kid",
      "LOCAL-HKDF-SHA256,x-kid",
      "AWS-KMS-AES-256-GCM-SHA256,arn:west",
      "AWS-KMS-AES-256-GCM-SHA256,arn:east"
    })
    void a_slot_naming_a_forbidden_alg_kid_or_key_is_forbidden(String alg, String kid) {
      assertThat(policy.slotForbidden(alg, kid)).isTrue();
    }

    @ParameterizedTest
    @CsvSource({
      "LOCAL-HKDF-SHA256,a-kid",
      "LOCAL-HKDF-SHA256,unknown-kid",
      "AWS-KMS-AES-256-GCM-SHA256,arn:north"
    })
    void any_other_slot_is_not_forbidden(String alg, String kid) {
      assertThat(policy.slotForbidden(alg, kid)).isFalse();
    }
  }

  @Nested
  class Open_only {

    private final Policy policy =
        Policy.openOnly(
            "prod",
            SeededEngines.refs(List.of(local("a"))),
            List.of(),
            NOTHING,
            BUILT_INS,
            ConfigFixtures::wrapper);

    @Test
    void reports_that_it_is_open_only() {
      var sealing = policy(List.of(local("a")), NOTHING);

      assertThat(policy.openOnly()).isTrue();
      assertThat(sealing.openOnly()).isFalse();
      assertThatCode(sealing::requireSealing).doesNotThrowAnyException();
    }

    static Stream<Named<Consumer<Policy>>> sealSettings() {
      return Stream.of(
          named("seal keys", Policy::sealKeys),
          named("seal cipher", Policy::sealCipher),
          named("frame size", Policy::frameSize),
          named("seal signer", Policy::sealSigner),
          named("the sealing check", Policy::requireSealing));
    }

    @ParameterizedTest
    @MethodSource("sealSettings")
    void has_no_seal_settings(Consumer<Policy> setting) {
      assertThatThrownBy(() -> setting.accept(policy))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("this Bulla instance is open-only");
    }

    @Test
    void still_matches_slots_ciphers_and_its_deployment() {
      assertThat(policy.matchSlot(ConfigFixtures.LOCAL_ALG, "a-kid")).isPresent();
      assertThat(policy.cipher(TestCiphers.AES.id())).isPresent();
      assertThat(policy.deployment()).isEqualTo("prod");
    }
  }
}
