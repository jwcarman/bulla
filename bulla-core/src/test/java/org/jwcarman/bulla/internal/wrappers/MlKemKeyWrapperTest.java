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
package org.jwcarman.bulla.internal.wrappers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.ServiceLoader;
import java.util.stream.Stream;
import javax.crypto.KDF;
import javax.crypto.spec.HKDFParameterSpec;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.LocalKeyHolder;
import org.jwcarman.bulla.internal.crypto.Entropy;
import org.jwcarman.bulla.internal.engine.PrivateKeyHolders;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.format.Hex;
import org.jwcarman.bulla.internal.format.Labels;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.SuiteHash;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class MlKemKeyWrapperTest {

  private static final BindHash BIND = BindHash.of(new byte[32]);
  private static final String OPEN_FAILURE = "envelope could not be opened";
  private static final int SPKI_PREFIX = 22;
  private static final String HELD_REF = "local:kem";

  /** The three suites, each with two key pairs generated once. */
  enum Variant {
    ML_KEM_768(
        "ML-KEM-768-SHA256",
        "ML-KEM-768",
        1184,
        1088,
        "522a1787ebd739d8894fbae7775fdfcf1550736d33257d44a5b60fa947f7213c",
        2400,
        "30820978020100300b060960864801650304040204820964048209" + "60"),
    ML_KEM_1024(
        "ML-KEM-1024-SHA256",
        "ML-KEM-1024",
        1568,
        1568,
        "e56ad90420a9e11d784556b37a44f759cce91db88c5d285897068c9be4813b1c",
        3168,
        "30820c78020100300b060960864801650304040304820c6404820c60"),
    ML_KEM_1024_SHA384(
        "ML-KEM-1024-SHA384",
        "ML-KEM-1024",
        1568,
        1568,
        "bc6675ed21aa45ef848bcadfb1fce0d11e76b7032550a2c38227b822caf3fb95",
        3168,
        "30820c78020100300b060960864801650304040304820c6404820c60");

    final String alg;
    final int publicLength;
    final int ciphertextLength;
    final String knownKwk;
    final int expandedLength;
    final String expandedHeaderHex;
    final KeyPair pair;
    final KeyPair other;

    Variant(
        String alg,
        String parameterSet,
        int publicLength,
        int ciphertextLength,
        String knownKwk,
        int expandedLength,
        String expandedHeaderHex) {
      this.expandedLength = expandedLength;
      this.expandedHeaderHex = expandedHeaderHex;
      this.alg = alg;
      this.publicLength = publicLength;
      this.ciphertextLength = ciphertextLength;
      this.knownKwk = knownKwk;
      this.pair = generate(parameterSet);
      this.other = generate(parameterSet);
    }

    private static KeyPair generate(String parameterSet) {
      try {
        return KeyPairGenerator.getInstance(parameterSet).generateKeyPair();
      } catch (NoSuchAlgorithmException e) {
        throw new IllegalStateException(e);
      }
    }

    MlKemKeyWrapper wrapper() {
      return switch (this) {
        case ML_KEM_768 -> new MlKemKeyWrapper.Kem768();
        case ML_KEM_1024 -> new MlKemKeyWrapper.Kem1024();
        case ML_KEM_1024_SHA384 -> new MlKemKeyWrapper.Kem1024Sha384();
      };
    }

    MlKemKeyWrapper seeded(Entropy entropy) {
      return switch (this) {
        case ML_KEM_768 -> new MlKemKeyWrapper.Kem768(entropy);
        case ML_KEM_1024 -> new MlKemKeyWrapper.Kem1024(entropy);
        case ML_KEM_1024_SHA384 -> new MlKemKeyWrapper.Kem1024Sha384(entropy);
      };
    }

    MlKemKeyWrapper held(LocalKeyHolder holder) {
      var holders = PrivateKeyHolders.load(List.of(holder));
      return switch (this) {
        case ML_KEM_768 -> new MlKemKeyWrapper.Kem768(holders);
        case ML_KEM_1024 -> new MlKemKeyWrapper.Kem1024(holders);
        case ML_KEM_1024_SHA384 -> new MlKemKeyWrapper.Kem1024Sha384(holders);
      };
    }

    KeyRef heldKey() {
      return ref(Map.of("public-key", rawPublic(), "private-key-ref", HELD_REF));
    }

    Variant otherVariant() {
      return this == ML_KEM_768 ? ML_KEM_1024 : ML_KEM_768;
    }

    String rawPublic() {
      return rawPublic(pair);
    }

    String rawPublic(KeyPair keys) {
      var spki = keys.getPublic().getEncoded();
      return b64(Arrays.copyOfRange(spki, SPKI_PREFIX, spki.length));
    }

    /** A PKCS#8 expanded-form key whose interior is all zero, so its hash check must fail. */
    String corruptExpandedPrivateKey() {
      var header = HexFormat.of().parseHex(expandedHeaderHex);
      return b64(Arrays.copyOf(header, header.length + expandedLength));
    }

    String privateKey() {
      return b64(pair.getPrivate().getEncoded());
    }

    KeyRef fullKey() {
      return ref(Map.of("public-key", rawPublic(), "private-key", privateKey()));
    }

    KeyRef writerOnlyKey() {
      return ref(Map.of("public-key", rawPublic()));
    }

    KeyRef ref(Map<String, String> settings) {
      return new KeyRef("main", alg, "k1", KeySettings.of(settings));
    }
  }

  private static String b64(byte[] bytes) {
    return Base64.getEncoder().encodeToString(bytes);
  }

  private static byte[] pattern(int multiplier, int offset, int length) {
    var bytes = new byte[length];
    for (var i = 0; i < length; i++) {
      bytes[i] = (byte) (i * multiplier + offset);
    }
    return bytes;
  }

  @Test
  void no_variant_is_a_service_provider_because_core_constructs_them() {
    var algs =
        ServiceLoader.load(KeyWrapper.class).stream()
            .map(ServiceLoader.Provider::get)
            .map(KeyWrapper::alg)
            .toList();

    assertThat(algs)
        .as("bulla-core registers no KeyWrapper service: it constructs its own wrappers")
        .isEmpty();
  }

  @ParameterizedTest
  @EnumSource(Variant.class)
  void alg_is_the_suite_id(Variant variant) {
    assertThat(variant.wrapper().alg()).isEqualTo(variant.alg);
  }

  @Nested
  class RoundTrip {

    @ParameterizedTest
    @EnumSource(Variant.class)
    void new_and_recovered_kwk_match(Variant variant) {
      var wrapper = variant.wrapper();
      var key = variant.fullKey();
      var created = wrapper.newKwk(key, BIND);
      var recovered = wrapper.recoverKwk(key, created.fields(), BIND);

      assertThat(recovered.kwk().bytes()).isEqualTo(created.kwk().bytes());
      assertThat(recovered.keyVersion()).isEmpty();
      assertThat(created.keyVersion()).isEmpty();
      assertThat(created.fields().names()).containsExactly("kemct");
      assertThat(created.fields().require("kemct")).hasSize(variant.ciphertextLength);
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void each_new_kwk_gets_a_fresh_ciphertext_and_key(Variant variant) {
      var wrapper = variant.wrapper();
      var key = variant.writerOnlyKey();
      var first = wrapper.newKwk(key, BIND);
      var second = wrapper.newKwk(key, BIND);

      assertThat(first.fields()).isNotEqualTo(second.fields());
      assertThat(first.kwk().bytes()).isNotEqualTo(second.kwk().bytes());
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void tampered_kemct_gives_a_different_kwk_not_an_error(Variant variant) {
      var wrapper = variant.wrapper();
      var key = variant.fullKey();
      var created = wrapper.newKwk(key, BIND);
      var kemct = created.fields().require("kemct");
      kemct[0] ^= 1;
      var tampered = Fields.of(Map.of("kemct", kemct));

      var recovered = wrapper.recoverKwk(key, tampered, BIND);

      assertThat(recovered.kwk().bytes()).isNotEqualTo(created.kwk().bytes());
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void a_different_private_key_recovers_a_different_kwk(Variant variant) {
      var wrapper = variant.wrapper();
      var created = wrapper.newKwk(variant.fullKey(), BIND);
      var otherPrivate = b64(variant.other.getPrivate().getEncoded());
      var other =
          variant.ref(Map.of("public-key", variant.rawPublic(), "private-key", otherPrivate));

      var recovered = wrapper.recoverKwk(other, created.fields(), BIND);

      assertThat(recovered.kwk().bytes()).isNotEqualTo(created.kwk().bytes());
    }
  }

  @Nested
  class WriterOnly {

    @ParameterizedTest
    @EnumSource(Variant.class)
    void a_writer_only_key_can_seal_but_recover_throws_key_unusable(Variant variant) {
      var wrapper = variant.wrapper();
      var key = variant.writerOnlyKey();
      var created = wrapper.newKwk(key, BIND);
      var fields = created.fields();

      assertThat(created.kwk().bytes()).hasSize(32);
      assertThatThrownBy(() -> wrapper.recoverKwk(key, fields, BIND))
          .isExactlyInstanceOf(KeyUnusableException.class)
          .hasMessage("key 'main' is unusable")
          .hasCauseExactlyInstanceOf(IllegalStateException.class);
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void only_a_key_with_a_private_key_can_open(Variant variant) {
      var wrapper = variant.wrapper();

      assertThat(wrapper.canOpen(variant.writerOnlyKey())).isFalse();
      assertThat(wrapper.canOpen(variant.fullKey())).isTrue();
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void a_writer_only_key_validates(Variant variant) {
      var wrapper = variant.wrapper();
      var key = variant.writerOnlyKey();

      assertThatCode(() -> wrapper.validate(key)).doesNotThrowAnyException();
    }
  }

  @Nested
  class Describe {

    /** sha256: and the first 8 and last 4 hex characters of SHA-256 over the raw public key. */
    private static String fingerprint(Variant variant) throws NoSuchAlgorithmException {
      var raw = Base64.getDecoder().decode(variant.rawPublic());
      var hex = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw));
      return "sha256:" + hex.substring(0, 8) + "\u2026" + hex.substring(60);
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void a_key_pair_shows_its_kid_and_public_key_fingerprint(Variant variant)
        throws NoSuchAlgorithmException {
      assertThat(variant.wrapper().describe(variant.fullKey()))
          .isEqualTo("kid k1, public-key " + fingerprint(variant));
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void a_writer_only_key_says_so(Variant variant) throws NoSuchAlgorithmException {
      assertThat(variant.wrapper().describe(variant.writerOnlyKey()))
          .isEqualTo("kid k1, public-key " + fingerprint(variant) + ", writer-only");
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void never_shows_the_private_key_in_any_form(Variant variant) {
      var pkcs8 = variant.pair.getPrivate().getEncoded();
      var description = variant.wrapper().describe(variant.fullKey());

      assertThat(description)
          .doesNotContain(
              variant.privateKey(),
              variant.privateKey().substring(0, 16),
              HexFormat.of().formatHex(pkcs8).substring(0, 16),
              HexFormat.of().formatHex(Arrays.copyOfRange(pkcs8, pkcs8.length - 32, pkcs8.length)));
    }
  }

  @Nested
  class KnownAnswer {

    @ParameterizedTest
    @EnumSource(Variant.class)
    void fixed_secret_key_and_ciphertext_give_the_independently_computed_kwk(Variant variant) {
      var secret = pattern(1, 0, 32);
      var ekRaw = pattern(3, 1, variant.publicLength);
      var kemct = pattern(7, 5, variant.ciphertextLength);

      var kwk = variant.wrapper().deriveKwk(secret, ekRaw, kemct);

      assertThat(Hex.encode(kwk.bytes())).isEqualTo(variant.knownKwk);
    }

    @Test
    void the_sha384_suite_derives_with_hkdf_sha384_over_sha384_of_the_public_key()
        throws GeneralSecurityException {
      var variant = Variant.ML_KEM_1024_SHA384;
      var secret = pattern(1, 0, 32);
      var ekRaw = pattern(3, 1, variant.publicLength);
      var kemct = pattern(7, 5, variant.ciphertextLength);

      var kwk = variant.wrapper().deriveKwk(secret, ekRaw, kemct);

      var info =
          new ByteWriter()
              .raw(Labels.label("key1/mlkem"))
              .str8(variant.alg)
              .raw(MessageDigest.getInstance("SHA-384").digest(ekRaw))
              .bytes16(kemct)
              .toByteArray();
      var spec = HKDFParameterSpec.ofExtract().addIKM(secret).thenExpand(info, 32);
      assertThat(kwk.bytes()).isEqualTo(KDF.getInstance("HKDF-SHA384").deriveData(spec));
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void declares_the_hash_its_id_names(Variant variant) {
      var expected = variant == Variant.ML_KEM_1024_SHA384 ? SuiteHash.SHA_384 : SuiteHash.SHA_256;
      assertThat(variant.wrapper().hash()).isEqualTo(expected);
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void fixed_entropy_makes_encapsulation_deterministic(Variant variant) {
      var seed = pattern(1, 9, 32);
      var key = variant.writerOnlyKey();
      var first = variant.seeded(out -> System.arraycopy(seed, 0, out, 0, out.length));
      var second = variant.seeded(out -> System.arraycopy(seed, 0, out, 0, out.length));

      var one = first.newKwk(key, BIND);
      var two = second.newKwk(key, BIND);

      assertThat(one.fields()).isEqualTo(two.fields());
      assertThat(one.kwk().bytes()).isEqualTo(two.kwk().bytes());
    }
  }

  @Nested
  class ValidateFields {
    static Stream<Arguments> wrongLengths() {
      var cases = new ArrayList<Arguments>();
      for (var variant : Variant.values()) {
        for (var delta : List.of(-variant.ciphertextLength, -1, 1)) {
          cases.add(Arguments.of(variant, variant.ciphertextLength + delta));
        }
      }
      return cases.stream();
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void exactly_the_right_ciphertext_length_is_accepted(Variant variant) {
      var wrapper = variant.wrapper();
      var fields = Fields.of(Map.of("kemct", new byte[variant.ciphertextLength]));

      assertThatCode(() -> wrapper.validateFields(fields)).doesNotThrowAnyException();
    }

    @ParameterizedTest
    @MethodSource("wrongLengths")
    void kemct_of_the_wrong_length_is_refused(Variant variant, int length) {
      var wrapper = variant.wrapper();
      var fields = Fields.of(Map.of("kemct", new byte[length]));

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasMessage(OPEN_FAILURE)
          .hasNoCause();
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void extra_field_is_refused(Variant variant) {
      var wrapper = variant.wrapper();
      var fields =
          Fields.of(Map.of("kemct", new byte[variant.ciphertextLength], "extra", new byte[1]));

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasMessage(OPEN_FAILURE)
          .hasNoCause();
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void missing_kemct_is_refused(Variant variant) {
      var wrapper = variant.wrapper();
      var fields = Fields.of(Map.of("other", new byte[variant.ciphertextLength]));

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasMessage(OPEN_FAILURE)
          .hasNoCause();
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void recover_validates_the_fields_itself(Variant variant) {
      var wrapper = variant.wrapper();
      var key = variant.fullKey();
      var fields = Fields.of(Map.of("kemct", new byte[variant.ciphertextLength - 1]));

      assertThatThrownBy(() -> wrapper.recoverKwk(key, fields, BIND))
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasMessage(OPEN_FAILURE)
          .hasNoCause();
    }
  }

  @Nested
  class ValidateKey {
    static Stream<Arguments> wrongPublicKeyLengths() {
      var cases = new ArrayList<Arguments>();
      for (var variant : Variant.values()) {
        for (var length : List.of(0, variant.publicLength - 1, variant.publicLength + 1)) {
          cases.add(Arguments.of(variant, length));
        }
      }
      return cases.stream();
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void a_matching_key_pair_is_accepted(Variant variant) {
      var wrapper = variant.wrapper();
      var key = variant.fullKey();

      assertThatCode(() -> wrapper.validate(key)).doesNotThrowAnyException();
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void a_mismatched_key_pair_is_refused_naming_the_setting(Variant variant) {
      var wrapper = variant.wrapper();
      var otherPrivate = b64(variant.other.getPrivate().getEncoded());
      var key = variant.ref(Map.of("public-key", variant.rawPublic(), "private-key", otherPrivate));

      assertThatThrownBy(() -> wrapper.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("private-key")
          .hasMessageNotContaining(otherPrivate)
          .hasNoCause();
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void unknown_setting_is_refused_by_name(Variant variant) {
      var wrapper = variant.wrapper();
      var settings = new HashMap<>(Map.of("public-key", variant.rawPublic()));
      settings.put("privte-key", "secret-value");
      var key = variant.ref(settings);

      assertThatThrownBy(() -> wrapper.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("privte-key")
          .hasMessageNotContaining("secret-value")
          .hasNoCause();
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void missing_public_key_is_refused_by_name(Variant variant) {
      var wrapper = variant.wrapper();
      var key = variant.ref(Map.of("private-key", variant.privateKey()));

      assertThatThrownBy(() -> wrapper.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("public-key")
          .hasNoCause();
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void public_key_that_is_not_base64_is_refused(Variant variant) {
      var wrapper = variant.wrapper();
      var key = variant.ref(Map.of("public-key", "not base64 !!"));

      assertThatThrownBy(() -> wrapper.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("public-key")
          .hasMessageNotContaining("not base64")
          .hasNoCause();
    }

    @ParameterizedTest
    @MethodSource("wrongPublicKeyLengths")
    void public_key_of_the_wrong_length_is_refused(Variant variant, int length) {
      var wrapper = variant.wrapper();
      var key = variant.ref(Map.of("public-key", b64(new byte[length])));

      assertThatThrownBy(() -> wrapper.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("public-key")
          .hasNoCause();
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void public_key_with_out_of_range_coefficients_is_refused(Variant variant) {
      var wrapper = variant.wrapper();
      var raw = new byte[variant.publicLength];
      Arrays.fill(raw, (byte) 0xFF);
      var key = variant.ref(Map.of("public-key", b64(raw)));

      assertThatThrownBy(() -> wrapper.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("public-key")
          .hasNoCause();
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void private_key_that_is_not_pkcs8_is_refused(Variant variant) {
      var wrapper = variant.wrapper();
      var key =
          variant.ref(Map.of("public-key", variant.rawPublic(), "private-key", b64(new byte[50])));

      assertThatThrownBy(() -> wrapper.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("private-key")
          .hasNoCause();
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void corrupt_expanded_private_key_is_a_configuration_error_not_an_illegal_state(
        Variant variant) {
      var wrapper = variant.wrapper();
      var corrupt = variant.corruptExpandedPrivateKey();
      var key = variant.ref(Map.of("public-key", variant.rawPublic(), "private-key", corrupt));

      assertThatThrownBy(() -> wrapper.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("private-key")
          .hasMessageNotContaining(corrupt)
          .hasNoCause();
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void recover_with_a_corrupt_expanded_private_key_is_a_configuration_error(Variant variant) {
      var wrapper = variant.wrapper();
      var created = wrapper.newKwk(variant.writerOnlyKey(), BIND);
      var fields = created.fields();
      var corrupt = variant.corruptExpandedPrivateKey();
      var key = variant.ref(Map.of("public-key", variant.rawPublic(), "private-key", corrupt));

      assertThatThrownBy(() -> wrapper.recoverKwk(key, fields, BIND))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("private-key")
          .hasNoCause();
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void private_key_of_the_other_parameter_set_is_refused(Variant variant) {
      var wrapper = variant.wrapper();
      var foreign = b64(variant.otherVariant().pair.getPrivate().getEncoded());
      var key = variant.ref(Map.of("public-key", variant.rawPublic(), "private-key", foreign));

      assertThatThrownBy(() -> wrapper.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("private-key")
          .hasMessageNotContaining(foreign)
          .hasNoCause();
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void new_kwk_with_an_unusable_public_key_names_the_setting(Variant variant) {
      var wrapper = variant.wrapper();
      var raw = new byte[variant.publicLength];
      Arrays.fill(raw, (byte) 0xFF);
      var key = variant.ref(Map.of("public-key", b64(raw)));

      assertThatThrownBy(() -> wrapper.newKwk(key, BIND))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("public-key")
          .hasNoCause();
    }
  }

  @Nested
  class HeldKey {

    @ParameterizedTest
    @EnumSource(Variant.class)
    void a_held_key_recovers_what_a_writer_only_key_sealed(Variant variant) {
      var holder = new LocalKeyHolder().hold(HELD_REF, variant.pair);
      var created = variant.wrapper().newKwk(variant.writerOnlyKey(), BIND);

      var recovered = variant.held(holder).recoverKwk(variant.heldKey(), created.fields(), BIND);

      assertThat(recovered.kwk().bytes()).isEqualTo(created.kwk().bytes());
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void a_local_private_key_recovers_what_a_held_key_sealed(Variant variant) {
      var holder = new LocalKeyHolder().hold(HELD_REF, variant.pair);
      var created = variant.held(holder).newKwk(variant.heldKey(), BIND);

      var recovered = variant.wrapper().recoverKwk(variant.fullKey(), created.fields(), BIND);

      assertThat(recovered.kwk().bytes()).isEqualTo(created.kwk().bytes());
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void a_held_key_can_open_and_validates(Variant variant) {
      var wrapper = variant.held(new LocalKeyHolder().hold(HELD_REF, variant.pair));
      var key = variant.heldKey();

      assertThat(wrapper.canOpen(key)).isTrue();
      assertThat(wrapper.describe(key)).doesNotContain("writer-only");
      assertThatCode(() -> wrapper.validate(key)).doesNotThrowAnyException();
    }

    @ParameterizedTest
    @EnumSource(Variant.class)
    void a_held_key_of_another_pair_is_refused_naming_the_setting(Variant variant) {
      var wrapper = variant.held(new LocalKeyHolder().hold(HELD_REF, variant.other));
      var key = variant.heldKey();

      assertThatThrownBy(() -> wrapper.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage("key setting does not match the public key: private-key-ref");
    }

    @Test
    void both_private_key_settings_are_refused() {
      var variant = Variant.ML_KEM_768;
      var wrapper = variant.held(new LocalKeyHolder().hold(HELD_REF, variant.pair));
      var key =
          variant.ref(
              Map.of(
                  "public-key",
                  variant.rawPublic(),
                  "private-key",
                  variant.privateKey(),
                  "private-key-ref",
                  HELD_REF));

      assertThatThrownBy(() -> wrapper.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage("set private-key or private-key-ref, not both");
    }

    @Test
    void a_reference_no_holder_holds_is_refused_at_startup() {
      var variant = Variant.ML_KEM_768;
      var wrapper = variant.wrapper();
      var key = variant.heldKey();

      assertThatThrownBy(() -> wrapper.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("private-key-ref is not held by any private key holder");
    }

    @Test
    void a_holder_failing_at_startup_is_a_configuration_error_naming_the_failure() {
      var variant = Variant.ML_KEM_768;
      var failure = new KeyServiceUnavailableException("main", new IllegalStateException("down"));
      var wrapper = variant.held(new LocalKeyHolder().hold(HELD_REF, variant.pair).fail(failure));
      var key = variant.heldKey();

      assertThatThrownBy(() -> wrapper.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage(
              "private-key-ref could not be checked: the key service was unreachable at startup")
          .hasCause(failure);
    }

    @Test
    void a_holder_refusing_at_startup_is_named_with_its_cause() {
      var variant = Variant.ML_KEM_768;
      var failure = new EnvelopeOpenException();
      var wrapper = variant.held(new LocalKeyHolder().hold(HELD_REF, variant.pair).fail(failure));
      var key = variant.heldKey();

      assertThatThrownBy(() -> wrapper.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage("private-key-ref could not be checked: EnvelopeOpenException")
          .hasCause(failure);
    }

    @Test
    void a_holder_failing_on_open_reaches_the_caller_unchanged() {
      var variant = Variant.ML_KEM_768;
      var failure = new KeyServiceUnavailableException("main", new IllegalStateException("down"));
      var holder = new LocalKeyHolder().hold(HELD_REF, variant.pair);
      var wrapper = variant.held(holder);
      var key = variant.heldKey();
      var fields = wrapper.newKwk(key, BIND).fields();
      holder.fail(failure);

      assertThatThrownBy(() -> wrapper.recoverKwk(key, fields, BIND)).isSameAs(failure);
    }
  }
}
