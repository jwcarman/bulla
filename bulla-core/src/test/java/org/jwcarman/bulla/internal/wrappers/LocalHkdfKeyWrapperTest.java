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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.Map;
import java.util.ServiceLoader;
import javax.crypto.KDF;
import javax.crypto.spec.HKDFParameterSpec;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.internal.format.Hex;
import org.jwcarman.bulla.internal.format.Labels;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.SuiteHash;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class LocalHkdfKeyWrapperTest {

  private static final String ALG = "LOCAL-HKDF-SHA256";
  private static final BindHash BIND = BindHash.of(new byte[32]);

  private static byte[] sequence(int start, int length) {
    var bytes = new byte[length];
    for (var i = 0; i < length; i++) {
      bytes[i] = (byte) (start + i);
    }
    return bytes;
  }

  private static String b64(int length) {
    return Base64.getEncoder().encodeToString(sequence(0, length));
  }

  private static KeyRef key(Map<String, String> settings) {
    return new KeyRef("main", ALG, "k1", KeySettings.of(settings));
  }

  private static KeyRef validKey() {
    return key(Map.of("secret", b64(32)));
  }

  private final LocalHkdfKeyWrapper wrapper = new LocalHkdfKeyWrapper();

  @Test
  void alg_is_local_hkdf_sha256() {
    assertThat(wrapper.alg()).isEqualTo(ALG);
  }

  @Nested
  class RoundTrip {

    @Test
    void new_and_recovered_kwk_match() {
      var key = validKey();
      var created = wrapper.newKwk(key, BIND);
      var recovered = wrapper.recoverKwk(key, created.fields(), BIND);

      assertThat(recovered.kwk().bytes()).isEqualTo(created.kwk().bytes());
      assertThat(recovered.keyVersion()).isEmpty();
      assertThat(created.keyVersion()).isEmpty();
      assertThat(created.fields().names()).containsExactly("salt");
      assertThat(created.fields().require("salt")).hasSize(32);
    }

    @Test
    void each_new_kwk_gets_a_fresh_salt_and_key() {
      var key = validKey();
      var first = wrapper.newKwk(key, BIND);
      var second = wrapper.newKwk(key, BIND);

      assertThat(first.fields()).isNotEqualTo(second.fields());
      assertThat(first.kwk().bytes()).isNotEqualTo(second.kwk().bytes());
    }

    @Test
    void a_different_secret_recovers_a_different_kwk() {
      var created = wrapper.newKwk(validKey(), BIND);
      var otherSecret = Base64.getEncoder().encodeToString(sequence(1, 32));
      var other = key(Map.of("secret", otherSecret));
      var recovered = wrapper.recoverKwk(other, created.fields(), BIND);

      assertThat(recovered.kwk().bytes()).isNotEqualTo(created.kwk().bytes());
    }
  }

  @Nested
  class KnownAnswer {

    @Test
    void fixed_secret_and_salt_give_the_independently_computed_kwk() {
      var salt = sequence(0x80, 32);
      var fixed = new LocalHkdfKeyWrapper(out -> System.arraycopy(salt, 0, out, 0, out.length));
      var created = fixed.newKwk(validKey(), BIND);

      assertThat(Hex.encode(created.kwk().bytes()))
          .isEqualTo("43733be61cc2ed35d71de4dca7d44fb1a0e6c013a0982ba459342629ac201cbf");
      assertThat(created.fields().require("salt")).isEqualTo(salt);
    }

    @Test
    void recovering_with_the_fixed_salt_gives_the_same_kwk() {
      var fields = Fields.of(Map.of("salt", sequence(0x80, 32)));
      var recovered = wrapper.recoverKwk(validKey(), fields, BIND);

      assertThat(Hex.encode(recovered.kwk().bytes()))
          .isEqualTo("43733be61cc2ed35d71de4dca7d44fb1a0e6c013a0982ba459342629ac201cbf");
    }
  }

  @Nested
  class ValidateFields {

    @Test
    void exactly_a_32_byte_salt_is_accepted() {
      var fields = Fields.of(Map.of("salt", new byte[32]));
      wrapper.validateFields(fields);
      assertThat(fields.names()).containsExactly("salt");
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 31, 33})
    void salt_of_the_wrong_length_is_refused(int length) {
      var fields = Fields.of(Map.of("salt", new byte[length]));
      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasMessage("envelope could not be opened")
          .hasNoCause();
    }

    @Test
    void extra_field_is_refused() {
      var fields = Fields.of(Map.of("salt", new byte[32], "extra", new byte[1]));
      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasMessage("envelope could not be opened")
          .hasNoCause();
    }

    @Test
    void missing_salt_is_refused() {
      var fields = Fields.of(Map.of("other", new byte[32]));
      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasMessage("envelope could not be opened")
          .hasNoCause();
    }

    @Test
    void recover_validates_the_fields_itself() {
      var key = validKey();
      var fields = Fields.of(Map.of("salt", new byte[33]));
      assertThatThrownBy(() -> wrapper.recoverKwk(key, fields, BIND))
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasMessage("envelope could not be opened")
          .hasNoCause();
    }
  }

  @Nested
  class ValidateKey {

    @Test
    void a_32_byte_secret_is_accepted() {
      var key = validKey();
      wrapper.validate(key);
      assertThat(key.settings().names()).containsExactly("secret");
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 16, 31, 33, 64})
    void secret_of_the_wrong_length_is_refused(int length) {
      var key = key(Map.of("secret", b64(length)));
      assertThatThrownBy(() -> wrapper.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("secret");
    }

    @Test
    void non_base64_secret_is_refused_without_echoing_it() {
      var key = key(Map.of("secret", "not*base64*value"));
      assertThatThrownBy(() -> wrapper.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("secret")
          .hasMessageNotContaining("not*base64*value");
    }

    @Test
    void missing_secret_is_refused() {
      var key = key(Map.of());
      assertThatThrownBy(() -> wrapper.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("secret");
    }

    @Test
    void unknown_setting_is_refused_by_name() {
      var key = key(Map.of("secret", b64(32), "secrt", "x"));
      assertThatThrownBy(() -> wrapper.validate(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("secrt");
    }

    @Test
    void newKwk_with_a_bad_secret_is_refused_as_configuration() {
      var key = key(Map.of("secret", b64(31)));
      assertThatThrownBy(() -> wrapper.newKwk(key, BIND))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("secret");
    }
  }

  @Nested
  class Sha384 {

    private final LocalHkdfKeyWrapper sha384 = LocalHkdfKeyWrapper.sha384();

    @Test
    void alg_and_hash_are_local_hkdf_sha384() {
      assertThat(sha384.alg()).isEqualTo("LOCAL-HKDF-SHA384");
      assertThat(sha384.hash()).isEqualTo(SuiteHash.SHA_384);
      assertThat(wrapper.hash()).isEqualTo(SuiteHash.SHA_256);
    }

    @Test
    void the_kwk_is_hkdf_sha384_of_the_secret_and_salt() throws GeneralSecurityException {
      var salt = sequence(0x80, 32);
      var fields = Fields.of(Map.of("salt", salt));
      var recovered = sha384.recoverKwk(validKey(), fields, BIND);

      var spec =
          HKDFParameterSpec.ofExtract()
              .addIKM(sequence(0, 32))
              .addSalt(salt)
              .thenExpand(Labels.label("key1/local"), 32);
      byte[] expected = KDF.getInstance("HKDF-SHA384").deriveData(spec);
      assertThat(recovered.kwk().bytes()).isEqualTo(expected);
    }

    @Test
    void new_and_recovered_kwk_match() {
      var key = validKey();
      var created = sha384.newKwk(key, BIND);
      var recovered = sha384.recoverKwk(key, created.fields(), BIND);

      assertThat(recovered.kwk().bytes()).isEqualTo(created.kwk().bytes());
      assertThat(created.fields().require("salt")).hasSize(32);
    }
  }

  @Nested
  class Discovery {

    @Test
    void it_is_not_a_service_provider_because_core_constructs_it() {
      var found =
          ServiceLoader.load(KeyWrapper.class).stream()
              .map(ServiceLoader.Provider::get)
              .filter(LocalHkdfKeyWrapper.class::isInstance)
              .toList();

      assertThat(found).isEmpty();
    }
  }
}
