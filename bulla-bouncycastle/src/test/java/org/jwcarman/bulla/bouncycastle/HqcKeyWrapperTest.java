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
import java.util.ServiceLoader;
import java.util.stream.Stream;
import javax.crypto.KDF;
import javax.crypto.spec.HKDFParameterSpec;
import org.bouncycastle.pqc.crypto.hqc.HQCKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.hqc.HQCKeyPairGenerator;
import org.bouncycastle.pqc.crypto.hqc.HQCParameters;
import org.bouncycastle.pqc.crypto.hqc.HQCPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.hqc.HQCPublicKeyParameters;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.Kwk;
import org.jwcarman.bulla.spi.SuiteHash;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class HqcKeyWrapperTest {

  static final String VECTORS = "/hqc/20261012-vectors.txt";

  private static final List<Map<String, String>> RECORDS = Records.read(VECTORS);
  private static final BindHash BIND = BindHash.of(new byte[32]);

  /** A parameter set: its wrapper, Bouncy Castle's parameters and the encoding lengths. */
  record Level(
      String set,
      HqcKeyWrapper wrapper,
      HQCParameters parameters,
      int publicKeyLength,
      int ciphertextLength) {

    /** The first KAT record of this set. */
    Map<String, String> first() {
      return records().getFirst();
    }

    List<Map<String, String>> records() {
      return RECORDS.stream().filter(r -> set.equals(r.get("set"))).toList();
    }

    @Override
    public String toString() {
      return set;
    }
  }

  static final Level HQC_128 =
      new Level("HQC-128", new HqcKeyWrapper.Hqc128(), HQCParameters.hqc128, 2241, 4433);
  static final Level HQC_192 =
      new Level("HQC-192", new HqcKeyWrapper.Hqc192(), HQCParameters.hqc192, 4514, 8978);
  static final Level HQC_256 =
      new Level("HQC-256", new HqcKeyWrapper.Hqc256(), HQCParameters.hqc256, 7237, 14421);

  static Stream<Level> levels() {
    return Stream.of(HQC_128, HQC_192, HQC_256);
  }

  /** Every KAT record with its set. */
  static Stream<Arguments> vectors() {
    return levels().flatMap(level -> level.records().stream().map(r -> Arguments.of(level, r)));
  }

  private static String base64(String hex) {
    return Base64.getEncoder().encodeToString(Records.hex(hex));
  }

  private static KeyRef key(Level level, Map<String, String> settings) {
    return new KeyRef("hqc", level.wrapper().alg(), "hqc-kid", KeySettings.of(settings));
  }

  /** A key pair from a KAT record: both settings, base64. */
  static KeyRef fullKey(Level level, Map<String, String> vector) {
    return key(
        level,
        Map.of("public-key", base64(vector.get("pk")), "private-key", base64(vector.get("sk"))));
  }

  static KeyRef writerOnlyKey(Level level, Map<String, String> vector) {
    return key(level, Map.of("public-key", base64(vector.get("pk"))));
  }

  private static Fields kemct(byte[] ct) {
    return Fields.of(Map.of("kemct", ct));
  }

  /**
   * The KWK recomputed with the JDK alone: HKDF-SHA256(ikm = ss, info = str8("bulla/key1/hqc") ||
   * str8(alg) || SHA-256(pk) || bytes16(ct)), no salt.
   */
  private static byte[] expectedKwk(String alg, byte[] ss, byte[] pk, byte[] ct)
      throws GeneralSecurityException {
    var info = new ByteArrayOutputStream();
    byte[] label = "bulla/key1/hqc".getBytes(US_ASCII);
    info.write(label.length);
    info.writeBytes(label);
    byte[] algBytes = alg.getBytes(US_ASCII);
    info.write(algBytes.length);
    info.writeBytes(algBytes);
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
    void the_three_sets_are_discovered_once_each_through_the_service_loader() {
      var discovered =
          ServiceLoader.load(KeyWrapper.class).stream()
              .map(ServiceLoader.Provider::get)
              .filter(HqcKeyWrapper.class::isInstance)
              .map(KeyWrapper::alg)
              .toList();

      assertThat(discovered)
          .containsExactlyInAnyOrder(
              "HQC-128-20261012-SHA256", "HQC-192-20261012-SHA256", "HQC-256-20261012-SHA256");
    }

    @Test
    void the_ids_name_the_specification_date_and_end_in_their_hash() {
      assertThat(HqcKeyWrapper.Hqc128.ALG_ID).isEqualTo("HQC-128-20261012-SHA256");
      assertThat(HqcKeyWrapper.Hqc192.ALG_ID).isEqualTo("HQC-192-20261012-SHA256");
      assertThat(HqcKeyWrapper.Hqc256.ALG_ID).isEqualTo("HQC-256-20261012-SHA256");
    }

    @ParameterizedTest
    @MethodSource("org.jwcarman.bulla.bouncycastle.HqcKeyWrapperTest#levels")
    void hash_with_sha_256_and_seal_with_a_public_key(Level level) {
      assertThat(level.wrapper().alg()).startsWith(level.set()).endsWith("-SHA256");
      assertThat(level.wrapper().hash()).isEqualTo(SuiteHash.SHA_256);
      assertThat(level.wrapper().sealsWithPublicKey()).isTrue();
    }

    @ParameterizedTest
    @MethodSource("org.jwcarman.bulla.bouncycastle.HqcKeyWrapperTest#levels")
    void are_available_on_the_bouncy_castle_whose_bytes_the_ids_name(Level level) {
      level.wrapper().checkAvailable();
    }

    @Test
    void sealing_and_opening_register_no_provider() {
      List<Provider> before = List.of(Security.getProviders());

      var key = fullKey(HQC_192, HQC_192.first());
      HQC_192.wrapper().validate(key);
      var sealed = HQC_192.wrapper().newKwk(key, BIND);
      HQC_192.wrapper().recoverKwk(key, sealed.fields(), BIND);

      assertThat(Security.getProviders()).containsExactlyElementsOf(before);
    }
  }

  /** Bouncy Castle against the HQC team's KATs: what pins the ids to the 2026-10-12 spec. */
  @Nested
  class Known_answer_tests {

    @ParameterizedTest(name = "{0} count {index}")
    @MethodSource("org.jwcarman.bulla.bouncycastle.HqcKeyWrapperTest#vectors")
    void key_generation_from_the_kat_seed_matches(Level level, Map<String, String> vector) {
      var generator = new HQCKeyPairGenerator();
      generator.init(
          new HQCKeyGenerationParameters(
              new NistKatRandom(Records.hex(vector.get("seed"))), level.parameters()));

      var pair = generator.generateKeyPair();

      assertThat(((HQCPublicKeyParameters) pair.getPublic()).getEncoded())
          .isEqualTo(Records.hex(vector.get("pk")));
      assertThat(((HQCPrivateKeyParameters) pair.getPrivate()).getEncoded())
          .isEqualTo(Records.hex(vector.get("sk")));
    }

    @ParameterizedTest(name = "{0} count {index}")
    @MethodSource("org.jwcarman.bulla.bouncycastle.HqcKeyWrapperTest#vectors")
    void the_wrapper_encapsulates_as_the_kat_does_and_derives_the_documented_kwk(
        Level level, Map<String, String> vector) throws GeneralSecurityException {
      // The harness draws seedKEM first, then encapsulation's m and salt, from one DRBG.
      var random = new NistKatRandom(Records.hex(vector.get("seed")));
      random.nextBytes(new byte[32]);
      byte[] ct = Records.hex(vector.get("ct"));
      byte[] expected =
          expectedKwk(
              level.wrapper().alg(),
              Records.hex(vector.get("ss")),
              Records.hex(vector.get("pk")),
              ct);

      var sealed = level.wrapper().withRandom(random).newKwk(writerOnlyKey(level, vector), BIND);

      assertThat(sealed.fields()).isEqualTo(kemct(ct));
      assertThat(sealed.keyVersion()).isEmpty();
      assertThat(bytes(sealed.kwk())).isEqualTo(expected);
    }

    @ParameterizedTest(name = "{0} count {index}")
    @MethodSource("org.jwcarman.bulla.bouncycastle.HqcKeyWrapperTest#vectors")
    void the_wrapper_recovers_the_documented_kwk_from_the_kat_ciphertext(
        Level level, Map<String, String> vector) throws GeneralSecurityException {
      byte[] ct = Records.hex(vector.get("ct"));
      byte[] expected =
          expectedKwk(
              level.wrapper().alg(),
              Records.hex(vector.get("ss")),
              Records.hex(vector.get("pk")),
              ct);

      var recovered = level.wrapper().recoverKwk(fullKey(level, vector), kemct(ct), BIND);

      assertThat(recovered.keyVersion()).isEmpty();
      assertThat(bytes(recovered.kwk())).isEqualTo(expected);
    }
  }

  @Nested
  class Round_trip {

    @ParameterizedTest
    @MethodSource("org.jwcarman.bulla.bouncycastle.HqcKeyWrapperTest#levels")
    void a_fresh_kwk_is_recovered_from_its_ciphertext(Level level) {
      var key = fullKey(level, level.first());
      var sealed = level.wrapper().newKwk(key, BIND);
      byte[] kwk = bytes(sealed.kwk());

      var recovered = level.wrapper().recoverKwk(key, sealed.fields(), BIND);

      assertThat(sealed.fields().require("kemct")).hasSize(level.ciphertextLength());
      assertThat(bytes(recovered.kwk())).isEqualTo(kwk);
    }

    @Test
    void every_encapsulation_is_fresh() {
      var key = writerOnlyKey(HQC_128, HQC_128.first());

      var first = HQC_128.wrapper().newKwk(key, BIND).fields().require("kemct");
      var second = HQC_128.wrapper().newKwk(key, BIND).fields().require("kemct");

      assertThat(first).isNotEqualTo(second);
    }
  }

  @Nested
  class Writer_only_keys {

    @ParameterizedTest
    @MethodSource("org.jwcarman.bulla.bouncycastle.HqcKeyWrapperTest#levels")
    void validate_and_seal(Level level) {
      var key = writerOnlyKey(level, level.first());
      level.wrapper().validate(key);

      assertThat(level.wrapper().newKwk(key, BIND).fields().require("kemct"))
          .hasSize(level.ciphertextLength());
    }

    @Test
    void cannot_open() {
      var vector = HQC_192.first();

      assertThat(HQC_192.wrapper().canOpen(writerOnlyKey(HQC_192, vector))).isFalse();
      assertThat(HQC_192.wrapper().canOpen(fullKey(HQC_192, vector))).isTrue();
    }

    @Test
    void recovering_a_kwk_is_refused_as_key_unusable() {
      var key = writerOnlyKey(HQC_192, HQC_192.first());
      var fields = kemct(Records.hex(HQC_192.first().get("ct")));
      var wrapper = HQC_192.wrapper();

      assertThatThrownBy(() -> wrapper.recoverKwk(key, fields, BIND))
          .isExactlyInstanceOf(KeyUnusableException.class)
          .hasMessageContaining("hqc");
    }

    @Test
    void are_described_as_writer_only() {
      var vector = HQC_192.first();

      assertThat(HQC_192.wrapper().describe(writerOnlyKey(HQC_192, vector)))
          .matches("kid hqc-kid, public-key sha256:[0-9a-f]{8}\u2026[0-9a-f]{4}, writer-only");
      assertThat(HQC_192.wrapper().describe(fullKey(HQC_192, vector)))
          .matches("kid hqc-kid, public-key sha256:[0-9a-f]{8}\u2026[0-9a-f]{4}");
    }
  }

  @Nested
  class Key_validation {

    private static void assertRefused(Level level, Map<String, String> settings, String message) {
      var key = key(level, settings);
      var wrapper = level.wrapper();

      assertThatThrownBy(() -> wrapper.validate(key))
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

    @ParameterizedTest
    @MethodSource("org.jwcarman.bulla.bouncycastle.HqcKeyWrapperTest#levels")
    void a_full_key_validates(Level level) {
      var key = fullKey(level, level.first());

      level.wrapper().validate(key);

      assertThat(level.wrapper().canOpen(key)).isTrue();
    }

    @Test
    void an_unknown_setting_is_refused() {
      var settings = settings(base64(HQC_128.first().get("pk")), null);
      settings.put("secret", "x");

      assertRefused(HQC_128, settings, "unknown setting for key hqc: secret");
    }

    @Test
    void a_missing_public_key_is_refused() {
      assertRefused(
          HQC_128, Map.of("private-key", base64(HQC_128.first().get("sk"))), "public-key");
    }

    @ParameterizedTest
    @MethodSource("org.jwcarman.bulla.bouncycastle.HqcKeyWrapperTest#levels")
    void a_public_key_of_the_wrong_length_is_refused(Level level) {
      byte[] shortKey =
          Arrays.copyOf(Records.hex(level.first().get("pk")), level.publicKeyLength() - 1);

      assertRefused(
          level,
          settings(Base64.getEncoder().encodeToString(shortKey), null),
          "must decode to exactly " + level.publicKeyLength() + " bytes: public-key");
    }

    @Test
    void a_public_key_of_another_set_is_refused() {
      assertRefused(
          HQC_192,
          settings(base64(HQC_128.first().get("pk")), null),
          "must decode to exactly 4514 bytes: public-key");
    }

    @Test
    void a_private_key_of_the_wrong_length_is_refused() {
      byte[] longSeed = Arrays.copyOf(Records.hex(HQC_128.first().get("sk")), 33);

      assertRefused(
          HQC_128,
          settings(base64(HQC_128.first().get("pk")), Base64.getEncoder().encodeToString(longSeed)),
          "must decode to exactly 32 bytes: private-key");
    }

    @Test
    void a_private_key_of_another_key_pair_is_refused() {
      var other = HQC_128.records().get(1);

      assertRefused(
          HQC_128,
          settings(base64(HQC_128.first().get("pk")), base64(other.get("sk"))),
          "key setting does not match the public key: private-key");
    }

    @Test
    void messages_never_echo_key_material() {
      var other = HQC_128.records().get(1);
      var key = key(HQC_128, settings(base64(HQC_128.first().get("pk")), base64(other.get("sk"))));
      var wrapper = HQC_128.wrapper();

      assertThatThrownBy(() -> wrapper.validate(key))
          .message()
          .doesNotContain(base64(other.get("sk")))
          .doesNotContain(other.get("sk"));
    }
  }

  @Nested
  class Fields_validation {

    @ParameterizedTest
    @MethodSource("org.jwcarman.bulla.bouncycastle.HqcKeyWrapperTest#levels")
    void exactly_one_kemct_of_the_sets_length_is_accepted(Level level) {
      var fields = kemct(new byte[level.ciphertextLength()]);

      level.wrapper().validateFields(fields);

      assertThat(fields.names()).containsExactly("kemct");
    }

    @ParameterizedTest
    @MethodSource("org.jwcarman.bulla.bouncycastle.HqcKeyWrapperTest#levels")
    void a_short_kemct_is_refused_generically(Level level) {
      var fields = kemct(new byte[level.ciphertextLength() - 1]);
      var wrapper = level.wrapper();

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasNoCause();
    }

    @Test
    void a_kemct_of_another_set_is_refused_generically() {
      var fields = kemct(new byte[4433]);
      var wrapper = HQC_192.wrapper();

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void another_field_is_refused_generically() {
      var fields = Fields.of(Map.of("kemct", new byte[4433], "extra", new byte[1]));
      var wrapper = HQC_128.wrapper();

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void a_missing_kemct_is_refused_generically() {
      var fields = Fields.of(Map.of("blob", new byte[4433]));
      var wrapper = HQC_128.wrapper();

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void recovery_checks_the_fields_first() {
      var key = fullKey(HQC_128, HQC_128.first());
      var fields = kemct(new byte[4432]);
      var wrapper = HQC_128.wrapper();

      assertThatThrownBy(() -> wrapper.recoverKwk(key, fields, BIND))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }
  }

  @Nested
  class Tampered_ciphertexts {

    @ParameterizedTest
    @MethodSource("org.jwcarman.bulla.bouncycastle.HqcKeyWrapperTest#levels")
    void a_tampered_kemct_yields_an_unrelated_kwk(Level level) throws GeneralSecurityException {
      var vector = level.first();
      byte[] ct = Records.hex(vector.get("ct"));
      ct[0] ^= 1;
      byte[] genuine =
          expectedKwk(
              level.wrapper().alg(),
              Records.hex(vector.get("ss")),
              Records.hex(vector.get("pk")),
              Records.hex(vector.get("ct")));

      var recovered = level.wrapper().recoverKwk(fullKey(level, vector), kemct(ct), BIND);

      assertThat(bytes(recovered.kwk())).isNotEqualTo(genuine);
    }
  }
}
