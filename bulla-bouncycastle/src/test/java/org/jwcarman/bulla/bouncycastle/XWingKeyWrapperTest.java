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
package org.jwcarman.bulla.bouncycastle;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayOutputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.Provider;
import java.security.Security;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.ServiceLoader;
import java.util.stream.Stream;
import javax.crypto.KDF;
import javax.crypto.spec.HKDFParameterSpec;
import org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor;
import org.bouncycastle.pqc.crypto.xwing.XWingKEMGenerator;
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.xwing.XWingPublicKeyParameters;
import org.bouncycastle.util.test.FixedSecureRandom;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.Kwk;
import org.jwcarman.bulla.spi.SuiteHash;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class XWingKeyWrapperTest {

  static final String VECTORS = "/xwing/draft-11-vectors.txt";

  private static final List<Map<String, String>> RECORDS = Records.read(VECTORS);
  private static final Map<String, String> FIRST = RECORDS.getFirst();
  private static final BindHash BIND = BindHash.of(new byte[32]);
  private static final XWingKeyWrapper WRAPPER = new XWingKeyWrapper();

  static Stream<Map<String, String>> vectors() {
    return RECORDS.stream();
  }

  private static String base64(String hex) {
    return Base64.getEncoder().encodeToString(Records.hex(hex));
  }

  private static KeyRef key(Map<String, String> settings) {
    return new KeyRef("xwing", XWingKeyWrapper.ALG_ID, "xwing-kid", KeySettings.of(settings));
  }

  /** A key pair from a draft vector: both settings, base64. */
  static KeyRef fullKey(Map<String, String> vector) {
    return key(
        Map.of("public-key", base64(vector.get("pk")), "private-key", base64(vector.get("seed"))));
  }

  static KeyRef writerOnlyKey(Map<String, String> vector) {
    return key(Map.of("public-key", base64(vector.get("pk"))));
  }

  private static Fields kemct(byte[] ct) {
    return Fields.of(Map.of("kemct", ct));
  }

  /**
   * The KWK recomputed with the JDK alone: HKDF-SHA256(ikm = ss, info = str8("bulla/key1/xwing") ||
   * str8(alg) || SHA-256(pk) || bytes16(ct)), no salt.
   */
  private static byte[] expectedKwk(byte[] ss, byte[] pk, byte[] ct)
      throws GeneralSecurityException {
    var info = new ByteArrayOutputStream();
    byte[] label = "bulla/key1/xwing".getBytes(US_ASCII);
    info.write(label.length);
    info.writeBytes(label);
    byte[] alg = XWingKeyWrapper.ALG_ID.getBytes(US_ASCII);
    info.write(alg.length);
    info.writeBytes(alg);
    info.writeBytes(MessageDigest.getInstance("SHA-256").digest(pk));
    info.write(ct.length >> 8);
    info.write(ct.length & 0xff);
    info.writeBytes(ct);
    return KDF.getInstance("HKDF-SHA256")
        .deriveData(HKDFParameterSpec.ofExtract().addIKM(ss).thenExpand(info.toByteArray(), 32));
  }

  private static byte[] bytes(Kwk kwk) {
    try (kwk) {
      return kwk.bytes();
    }
  }

  @Nested
  class Registration {

    @Test
    void is_discovered_once_through_the_service_loader() {
      var discovered =
          ServiceLoader.load(KeyWrapper.class).stream()
              .map(ServiceLoader.Provider::get)
              .filter(XWingKeyWrapper.class::isInstance)
              .toList();

      assertThat(discovered)
          .singleElement()
          .extracting(KeyWrapper::alg)
          .isEqualTo(XWingKeyWrapper.ALG_ID);
    }

    @Test
    void the_id_names_the_draft_revision_and_ends_in_its_hash() {
      assertThat(WRAPPER.alg()).isEqualTo("X-WING-DRAFT-11-SHA256").endsWith("-SHA256");
      assertThat(WRAPPER.hash()).isEqualTo(SuiteHash.SHA_256);
    }

    @Test
    void is_available_on_the_bouncy_castle_it_needs() {
      WRAPPER.checkAvailable();
    }

    @Test
    void seals_with_a_public_key_so_its_keys_require_signatures() {
      assertThat(WRAPPER.sealsWithPublicKey()).isTrue();
    }

    @Test
    void sealing_and_opening_register_no_provider() {
      List<Provider> before = List.of(Security.getProviders());

      var key = fullKey(FIRST);
      WRAPPER.validate(key);
      var sealed = WRAPPER.newKwk(key, BIND);
      WRAPPER.recoverKwk(key, sealed.fields(), BIND);

      assertThat(Security.getProviders()).containsExactlyElementsOf(before);
    }
  }

  /** Bouncy Castle against the draft's own vectors: what pins the id to revision -11. */
  @Nested
  class Draft_vectors {

    @ParameterizedTest
    @MethodSource("org.jwcarman.bulla.bouncycastle.XWingKeyWrapperTest#vectors")
    void key_generation_from_the_seed_matches(Map<String, String> vector) {
      var privateKey = new XWingPrivateKeyParameters(Records.hex(vector.get("seed")));

      assertThat(privateKey.getPublicKeyParameters().getEncoded())
          .isEqualTo(Records.hex(vector.get("pk")));
    }

    @ParameterizedTest
    @MethodSource("org.jwcarman.bulla.bouncycastle.XWingKeyWrapperTest#vectors")
    void derandomized_encapsulation_matches(Map<String, String> vector) {
      var publicKey = new XWingPublicKeyParameters(Records.hex(vector.get("pk")));
      var random = new FixedSecureRandom(Records.hex(vector.get("eseed")));

      var encapsulated = new XWingKEMGenerator(random).generateEncapsulated(publicKey);

      assertThat(encapsulated.getEncapsulation()).isEqualTo(Records.hex(vector.get("ct")));
      assertThat(encapsulated.getSecret()).isEqualTo(Records.hex(vector.get("ss")));
    }

    @ParameterizedTest
    @MethodSource("org.jwcarman.bulla.bouncycastle.XWingKeyWrapperTest#vectors")
    void decapsulation_matches(Map<String, String> vector) {
      var privateKey = new XWingPrivateKeyParameters(Records.hex(vector.get("seed")));

      assertThat(new XWingKEMExtractor(privateKey).extractSecret(Records.hex(vector.get("ct"))))
          .isEqualTo(Records.hex(vector.get("ss")));
    }

    @ParameterizedTest
    @MethodSource("org.jwcarman.bulla.bouncycastle.XWingKeyWrapperTest#vectors")
    void the_wrapper_encapsulates_as_the_draft_does_and_derives_the_documented_kwk(
        Map<String, String> vector) throws GeneralSecurityException {
      var random = new FixedSecureRandom(Records.hex(vector.get("eseed")));
      byte[] ct = Records.hex(vector.get("ct"));
      byte[] expected =
          expectedKwk(Records.hex(vector.get("ss")), Records.hex(vector.get("pk")), ct);

      var sealed = new XWingKeyWrapper(random).newKwk(writerOnlyKey(vector), BIND);

      assertThat(sealed.fields()).isEqualTo(kemct(ct));
      assertThat(sealed.keyVersion()).isEmpty();
      assertThat(bytes(sealed.kwk())).isEqualTo(expected);
    }

    @ParameterizedTest
    @MethodSource("org.jwcarman.bulla.bouncycastle.XWingKeyWrapperTest#vectors")
    void the_wrapper_recovers_the_documented_kwk_from_the_draft_ciphertext(
        Map<String, String> vector) throws GeneralSecurityException {
      byte[] ct = Records.hex(vector.get("ct"));
      byte[] expected =
          expectedKwk(Records.hex(vector.get("ss")), Records.hex(vector.get("pk")), ct);

      var recovered = WRAPPER.recoverKwk(fullKey(vector), kemct(ct), BIND);

      assertThat(recovered.keyVersion()).isEmpty();
      assertThat(bytes(recovered.kwk())).isEqualTo(expected);
    }
  }

  @Nested
  class Round_trip {

    @Test
    void a_fresh_kwk_is_recovered_from_its_ciphertext() {
      var key = fullKey(FIRST);
      var sealed = WRAPPER.newKwk(key, BIND);
      byte[] kwk = bytes(sealed.kwk());

      var recovered = WRAPPER.recoverKwk(key, sealed.fields(), BIND);

      assertThat(sealed.fields().require("kemct")).hasSize(1120);
      assertThat(bytes(recovered.kwk())).isEqualTo(kwk);
    }

    @Test
    void every_encapsulation_is_fresh() {
      var key = writerOnlyKey(FIRST);

      var first = WRAPPER.newKwk(key, BIND).fields().require("kemct");
      var second = WRAPPER.newKwk(key, BIND).fields().require("kemct");

      assertThat(first).isNotEqualTo(second);
    }
  }

  @Nested
  class Writer_only_keys {

    @Test
    void validate_and_seal() {
      var key = writerOnlyKey(FIRST);
      WRAPPER.validate(key);

      assertThat(WRAPPER.newKwk(key, BIND).fields().require("kemct")).hasSize(1120);
    }

    @Test
    void cannot_open() {
      assertThat(WRAPPER.canOpen(writerOnlyKey(FIRST))).isFalse();
      assertThat(WRAPPER.canOpen(fullKey(FIRST))).isTrue();
    }

    @Test
    void recovering_a_kwk_is_refused_as_key_unusable() {
      var key = writerOnlyKey(FIRST);
      var fields = kemct(Records.hex(FIRST.get("ct")));

      assertThatThrownBy(() -> WRAPPER.recoverKwk(key, fields, BIND))
          .isExactlyInstanceOf(KeyUnusableException.class)
          .hasMessageContaining("xwing");
    }

    @Test
    void are_described_as_writer_only() {
      assertThat(WRAPPER.describe(writerOnlyKey(FIRST)))
          .matches("kid xwing-kid, public-key sha256:[0-9a-f]{8}\u2026[0-9a-f]{4}, writer-only");
      assertThat(WRAPPER.describe(fullKey(FIRST)))
          .matches("kid xwing-kid, public-key sha256:[0-9a-f]{8}\u2026[0-9a-f]{4}");
    }
  }

  @Nested
  class Held_keys {

    private static final String REF = "xwing:main";

    /** The vector's key held under {@link #REF}, with the holder core would resolve for it. */
    private static KeyRef heldKey(Map<String, String> vector, XWingKeyHolder holder) {
      var settings =
          KeySettings.of(Map.of("public-key", base64(vector.get("pk")), "private-key-ref", REF));
      return new KeyRef(
          "xwing", XWingKeyWrapper.ALG_ID, "xwing-kid", settings, Optional.ofNullable(holder));
    }

    private static XWingKeyHolder holding(Map<String, String> vector) {
      return new XWingKeyHolder().hold(REF, Records.hex(vector.get("seed")));
    }

    @Test
    void a_held_key_recovers_what_a_writer_only_key_sealed() {
      var created = WRAPPER.newKwk(writerOnlyKey(FIRST), BIND);
      var key = heldKey(FIRST, holding(FIRST));

      var recovered = WRAPPER.recoverKwk(key, created.fields(), BIND);

      assertThat(bytes(recovered.kwk())).isEqualTo(bytes(created.kwk()));
    }

    @Test
    void a_held_key_validates_and_can_open() {
      var key = heldKey(FIRST, holding(FIRST));

      WRAPPER.validate(key);

      assertThat(WRAPPER.canOpen(key)).isTrue();
      assertThat(WRAPPER.describe(key)).doesNotContain("writer-only");
    }

    @Test
    void a_held_key_of_another_pair_is_refused_naming_the_setting() {
      var key = heldKey(FIRST, holding(RECORDS.get(1)));

      assertThatThrownBy(() -> WRAPPER.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage("key setting does not match the public key: private-key-ref");
    }

    @Test
    void both_private_key_settings_are_refused() {
      var key =
          key(
              Map.of(
                  "public-key",
                  base64(FIRST.get("pk")),
                  "private-key",
                  base64(FIRST.get("seed")),
                  "private-key-ref",
                  REF));

      assertThatThrownBy(() -> WRAPPER.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage("set private-key or private-key-ref, not both");
    }

    @Test
    void a_reference_with_no_holder_is_refused() {
      var key = heldKey(FIRST, null);

      assertThatThrownBy(() -> WRAPPER.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage("private-key-ref is not held by any private key holder");
    }

    @Test
    void a_holder_failing_at_startup_is_a_configuration_error_naming_the_failure() {
      var failure = new KeyServiceUnavailableException("xwing", new IllegalStateException("down"));
      var key = heldKey(FIRST, holding(FIRST).fail(failure));

      assertThatThrownBy(() -> WRAPPER.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage(
              "private-key-ref could not be checked: the key service was unreachable at startup")
          .hasCause(failure);
    }

    @Test
    void a_holder_that_cannot_decapsulate_x_wing_is_refused_with_its_own_message() {
      var refusal = new BullaConfigurationException("this holder holds only ML-KEM keys");
      var key = heldKey(FIRST, holding(FIRST).fail(refusal));

      assertThatThrownBy(() -> WRAPPER.validate(key)).isSameAs(refusal);
    }

    @Test
    void a_holder_failing_on_open_reaches_the_caller_unchanged() {
      var failure = new KeyServiceUnavailableException("xwing", new IllegalStateException("down"));
      var holder = holding(FIRST);
      var key = heldKey(FIRST, holder);
      var fields = WRAPPER.newKwk(key, BIND).fields();
      holder.fail(failure);

      assertThatThrownBy(() -> WRAPPER.recoverKwk(key, fields, BIND)).isSameAs(failure);
    }
  }

  @Nested
  class Key_validation {

    private static void assertRefused(Map<String, String> settings, String message) {
      var key = key(settings);

      assertThatThrownBy(() -> WRAPPER.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining(message);
    }

    private static Map<String, String> settings(String publicKey, String privateKey) {
      var settings = new HashMap<String, String>();
      settings.put("public-key", publicKey);
      if (privateKey != null) {
        settings.put("private-key", privateKey);
      }
      return settings;
    }

    @Test
    void a_full_key_validates() {
      var key = fullKey(FIRST);

      WRAPPER.validate(key);

      assertThat(WRAPPER.canOpen(key)).isTrue();
    }

    @Test
    void an_unknown_setting_is_refused() {
      var settings = settings(base64(FIRST.get("pk")), null);
      settings.put("secret", "x");

      assertRefused(settings, "unknown setting for key xwing: secret");
    }

    @Test
    void a_missing_public_key_is_refused() {
      assertRefused(Map.of("private-key", base64(FIRST.get("seed"))), "public-key");
    }

    @Test
    void a_public_key_of_the_wrong_length_is_refused() {
      byte[] shortKey = Arrays.copyOf(Records.hex(FIRST.get("pk")), 1215);

      assertRefused(
          settings(Base64.getEncoder().encodeToString(shortKey), null),
          "must decode to exactly 1216 bytes: public-key");
    }

    @Test
    void a_public_key_failing_the_ml_kem_modulus_check_is_refused() {
      byte[] bad = Records.hex(FIRST.get("pk"));
      Arrays.fill(bad, 0, 2, (byte) 0xff);

      assertRefused(
          settings(Base64.getEncoder().encodeToString(bad), null),
          "key setting is not a valid X-Wing key: public-key");
    }

    @Test
    void a_public_key_with_a_small_order_x25519_part_is_refused() {
      byte[] bad = Records.hex(FIRST.get("pk"));
      Arrays.fill(bad, 1184, 1216, (byte) 0);

      assertRefused(
          settings(Base64.getEncoder().encodeToString(bad), null),
          "key setting is not a valid X-Wing key: public-key");
    }

    @Test
    void a_private_key_of_the_wrong_length_is_refused() {
      byte[] longSeed = Arrays.copyOf(Records.hex(FIRST.get("seed")), 33);

      assertRefused(
          settings(base64(FIRST.get("pk")), Base64.getEncoder().encodeToString(longSeed)),
          "must decode to exactly 32 bytes: private-key");
    }

    @Test
    void a_private_key_of_another_key_pair_is_refused() {
      var other = RECORDS.get(1);

      assertRefused(
          settings(base64(FIRST.get("pk")), base64(other.get("seed"))),
          "key setting does not match the public key: private-key");
    }

    @Test
    void messages_never_echo_key_material() {
      var other = RECORDS.get(1);
      var key = key(settings(base64(FIRST.get("pk")), base64(other.get("seed"))));

      assertThatThrownBy(() -> WRAPPER.validate(key))
          .message()
          .doesNotContain(base64(other.get("seed")))
          .doesNotContain(other.get("seed"));
    }
  }

  @Nested
  class Fields_validation {

    @Test
    void exactly_one_1120_byte_kemct_is_accepted() {
      var fields = kemct(new byte[1120]);

      WRAPPER.validateFields(fields);

      assertThat(fields.names()).containsExactly("kemct");
    }

    @Test
    void a_short_kemct_is_refused_generically() {
      var fields = kemct(new byte[1119]);

      assertThatThrownBy(() -> WRAPPER.validateFields(fields))
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasNoCause();
    }

    @Test
    void another_field_is_refused_generically() {
      var fields = Fields.of(Map.of("kemct", new byte[1120], "extra", new byte[1]));

      assertThatThrownBy(() -> WRAPPER.validateFields(fields))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void a_missing_kemct_is_refused_generically() {
      var fields = Fields.of(Map.of("blob", new byte[1120]));

      assertThatThrownBy(() -> WRAPPER.validateFields(fields))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void recovery_checks_the_fields_first() {
      var key = fullKey(FIRST);
      var fields = kemct(new byte[1088]);

      assertThatThrownBy(() -> WRAPPER.recoverKwk(key, fields, BIND))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }
  }

  @Nested
  class Tampered_ciphertexts {

    @Test
    void a_tampered_ml_kem_part_yields_an_unrelated_kwk() throws GeneralSecurityException {
      byte[] ct = Records.hex(FIRST.get("ct"));
      ct[0] ^= 1;
      byte[] genuine =
          expectedKwk(
              Records.hex(FIRST.get("ss")),
              Records.hex(FIRST.get("pk")),
              Records.hex(FIRST.get("ct")));

      var recovered = WRAPPER.recoverKwk(fullKey(FIRST), kemct(ct), BIND);

      assertThat(bytes(recovered.kwk())).isNotEqualTo(genuine);
    }

    @Test
    void an_x25519_part_that_makes_the_shared_secret_zero_is_refused_generically() {
      // The all-zero point has small order, so X25519 yields zero, which Bouncy Castle refuses.
      byte[] ct = Records.hex(FIRST.get("ct"));
      Arrays.fill(ct, 1088, 1120, (byte) 0);
      var key = fullKey(FIRST);
      var fields = kemct(ct);

      assertThatThrownBy(() -> WRAPPER.recoverKwk(key, fields, BIND))
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasNoCause();
    }
  }
}
