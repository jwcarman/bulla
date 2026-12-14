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
package org.jwcarman.bulla.spi;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SpiValueTypesTest {

  private static byte[] filled(int length, int value) {
    var bytes = new byte[length];
    Arrays.fill(bytes, (byte) value);
    return bytes;
  }

  @Nested
  class KwkBehaviour {

    @ParameterizedTest
    @ValueSource(ints = {0, 31, 33})
    void kwk_rejects_wrong_lengths(int length) {
      var bytes = new byte[length];
      assertThatThrownBy(() -> Kwk.of(bytes)).isExactlyInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void kwk_rejects_null() {
      assertThatThrownBy(() -> Kwk.of(null)).isExactlyInstanceOf(NullPointerException.class);
    }

    @Test
    void kwk_copies_in_and_out() {
      var input = filled(32, 7);
      var kwk = Kwk.of(input);
      input[0] = 0;
      var out = kwk.bytes();
      assertThat(out).isEqualTo(filled(32, 7));
      out[1] = 0;
      assertThat(kwk.bytes()).isEqualTo(filled(32, 7));
    }

    @Test
    void kwk_close_wipes() throws ReflectiveOperationException {
      var kwk = Kwk.of(filled(32, 9));
      var field = Kwk.class.getDeclaredField("bytes");
      field.setAccessible(true);
      var internal = (byte[]) field.get(kwk);
      kwk.close();
      assertThat(internal).containsOnly(0);
    }

    @Test
    void kwk_bytes_after_close_throws() {
      var kwk = Kwk.of(filled(32, 9));
      kwk.close();
      assertThatThrownBy(kwk::bytes).isExactlyInstanceOf(IllegalStateException.class);
    }

    @Test
    void kwk_close_is_idempotent() {
      var kwk = Kwk.of(filled(32, 9));
      kwk.close();
      kwk.close();
      assertThatThrownBy(kwk::bytes).isExactlyInstanceOf(IllegalStateException.class);
    }

    @Test
    void kwk_toString_hides_bytes() {
      var kwk = Kwk.of(filled(32, 0x41));
      assertThat(kwk).hasToString("Kwk[***]");
      kwk.close();
      assertThat(kwk).hasToString("Kwk[***]");
    }
  }

  @Nested
  class BindHashBehaviour {

    @ParameterizedTest
    @ValueSource(ints = {0, 31, 33, 47, 49, 64})
    void bind_hash_rejects_wrong_lengths(int length) {
      var bytes = new byte[length];
      assertThatThrownBy(() -> BindHash.of(bytes))
          .isExactlyInstanceOf(IllegalArgumentException.class);
    }

    @ParameterizedTest
    @EnumSource(SuiteHash.class)
    void bind_hash_accepts_every_suite_hash_length(SuiteHash hash) {
      assertThat(BindHash.of(new byte[hash.length()]).bytes()).hasSize(hash.length());
    }

    @Test
    void bind_hash_rejects_null() {
      assertThatThrownBy(() -> BindHash.of(null)).isExactlyInstanceOf(NullPointerException.class);
    }

    @Test
    void bind_hash_copies_and_hexes() {
      var input = filled(32, 0xab);
      var hash = BindHash.of(input);
      input[0] = 0;
      var out = hash.bytes();
      assertThat(out).isEqualTo(filled(32, 0xab));
      out[0] = 0;
      assertThat(hash.bytes()).isEqualTo(filled(32, 0xab));
      assertThat(hash.hex()).isEqualTo("ab".repeat(32));
      assertThat(hash).hasToString("BindHash[" + "ab".repeat(32) + "]");
    }

    @Test
    void bind_hash_is_value_equal() {
      var a = BindHash.of(filled(32, 1));
      var last = filled(32, 1);
      last[31] = 2;
      assertThat(a)
          .isEqualTo(a)
          .isEqualTo(BindHash.of(filled(32, 1)))
          .hasSameHashCodeAs(BindHash.of(filled(32, 1)))
          .isNotEqualTo(BindHash.of(last))
          .isNotEqualTo(null)
          .isNotEqualTo("x");
    }
  }

  @Nested
  class FieldsBehaviour {

    @Test
    void fields_are_copied_and_value_equal() {
      var value = filled(4, 5);
      var source = new HashMap<String, byte[]>();
      source.put("b", value);
      source.put("a", filled(2, 1));
      var fields = Fields.of(source);

      value[0] = 0;
      source.put("c", filled(1, 1));
      var out = fields.require("b");
      out[1] = 0;

      assertThat(fields.require("b")).isEqualTo(filled(4, 5));
      assertThat(fields.names()).containsExactly("a", "b");
      assertThat(fields)
          .isEqualTo(fields)
          .isEqualTo(Fields.of(Map.of("a", filled(2, 1), "b", filled(4, 5))))
          .hasSameHashCodeAs(Fields.of(Map.of("a", filled(2, 1), "b", filled(4, 5))))
          .isNotEqualTo(Fields.of(Map.of("a", filled(2, 1), "b", filled(4, 6))))
          .isNotEqualTo(Fields.of(Map.of("a", filled(2, 1))))
          .isNotEqualTo(null)
          .isNotEqualTo("x");
    }

    @Test
    void fields_names_are_unmodifiable() {
      var names = Fields.of(Map.of("a", filled(1, 1))).names();
      assertThatThrownBy(() -> names.add("z"))
          .isExactlyInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void fields_require_missing_throws_envelope_open() {
      var fields = Fields.of(Map.of("a", filled(1, 1)));
      assertThatThrownBy(() -> fields.require("missing"))
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasMessage("envelope could not be opened")
          .hasNoCause();
    }

    @Test
    void fields_toString_hides_values() {
      var fields = Fields.of(Map.of("salt", filled(4, 0x41)));
      assertThat(fields).hasToString("Fields[salt]");
    }

    @Test
    void fields_reject_nulls() {
      var nullValue = new HashMap<String, byte[]>();
      nullValue.put("a", null);
      var nullKey = new HashMap<String, byte[]>();
      nullKey.put(null, filled(1, 1));
      assertThatThrownBy(() -> Fields.of(null)).isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> Fields.of(nullValue))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> Fields.of(nullKey)).isExactlyInstanceOf(NullPointerException.class);
    }

    @Test
    void fields_require_rejects_null_name() {
      var fields = Fields.of(Map.of());
      assertThatThrownBy(() -> fields.require(null))
          .isExactlyInstanceOf(NullPointerException.class);
    }
  }

  @Nested
  class KeySettingsBehaviour {

    @Test
    void key_settings_require_returns_value() {
      var settings = KeySettings.of(Map.of("arn", "arn:aws:kms:x"));
      assertThat(settings.require("arn")).isEqualTo("arn:aws:kms:x");
    }

    @Test
    void key_settings_require_missing_names_setting() {
      var settings = KeySettings.of(Map.of("other", "secret-value"));
      assertThatThrownBy(() -> settings.require("master-key"))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("master-key")
          .hasMessageNotContaining("secret-value");
    }

    @Test
    void key_settings_optional() {
      var settings = KeySettings.of(Map.of("a", "1"));
      assertThat(settings.optional("a")).isEqualTo(Optional.of("1"));
      assertThat(settings.optional("b")).isEmpty();
    }

    @Test
    void key_settings_require_base64_decodes() {
      var settings = KeySettings.of(Map.of("k", "AQID"));
      assertThat(settings.requireBase64("k")).containsExactly(1, 2, 3);
    }

    @Test
    void key_settings_require_base64_missing_names_setting() {
      var settings = KeySettings.of(Map.of());
      assertThatThrownBy(() -> settings.requireBase64("k"))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("k");
    }

    @Test
    void key_settings_require_base64_invalid_names_setting_not_value() {
      var settings = KeySettings.of(Map.of("k", "!!not-base64-secret!!"));
      assertThatThrownBy(() -> settings.requireBase64("k"))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("k")
          .hasMessageNotContaining("not-base64-secret")
          .hasNoCause();
    }

    @Test
    void key_settings_list_splits_and_trims() {
      var settings = KeySettings.of(Map.of("l", " a, b ,,c ", "blank", "  "));
      assertThat(settings.list("l")).containsExactly("a", "b", "c");
      assertThat(settings.list("blank")).isEmpty();
      assertThat(settings.list("missing")).isEmpty();
    }

    @Test
    void key_settings_names_are_sorted_and_unmodifiable() {
      var settings = KeySettings.of(Map.of("b", "1", "a", "2"));
      var names = settings.names();
      assertThat(names).containsExactly("a", "b");
      assertThatThrownBy(() -> names.add("z"))
          .isExactlyInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void key_settings_are_copied() {
      var source = new HashMap<String, String>();
      source.put("a", "1");
      var settings = KeySettings.of(source);
      source.put("a", "2");
      assertThat(settings.require("a")).isEqualTo("1");
    }

    @Test
    void key_settings_toString_hides_values() {
      var settings = KeySettings.of(Map.of("master-key", "SECRETVALUE", "token", "TOK"));
      assertThat(settings).hasToString("KeySettings[master-key, token]");
    }

    @Test
    void key_settings_are_value_equal() {
      var a = KeySettings.of(Map.of("a", "1"));
      assertThat(a)
          .isEqualTo(a)
          .isEqualTo(KeySettings.of(Map.of("a", "1")))
          .hasSameHashCodeAs(KeySettings.of(Map.of("a", "1")))
          .isNotEqualTo(KeySettings.of(Map.of("a", "2")))
          .isNotEqualTo(null)
          .isNotEqualTo("x");
    }

    @Test
    void key_settings_reject_nulls() {
      var nullValue = new HashMap<String, String>();
      nullValue.put("a", null);
      var settings = KeySettings.of(Map.of());
      assertThatThrownBy(() -> KeySettings.of(null))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> KeySettings.of(nullValue))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> settings.require(null))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> settings.optional(null))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> settings.requireBase64(null))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> settings.list(null)).isExactlyInstanceOf(NullPointerException.class);
    }
  }

  @Nested
  class Records {

    private final KeySettings settings = KeySettings.of(Map.of("master-key", "SECRETVALUE"));

    @Test
    void key_ref_holds_components_and_hides_setting_values() {
      var ref = new KeyRef("main", "LOCAL-HKDF-SHA256", "k1", settings);
      assertThat(ref.name()).isEqualTo("main");
      assertThat(ref.alg()).isEqualTo("LOCAL-HKDF-SHA256");
      assertThat(ref.kid()).isEqualTo("k1");
      assertThat(ref.settings()).isSameAs(settings);
      assertThat(ref.toString()).doesNotContain("SECRETVALUE");
    }

    @Test
    void key_ref_rejects_nulls() {
      assertThatThrownBy(() -> new KeyRef(null, "a", "k", settings))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> new KeyRef("n", null, "k", settings))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> new KeyRef("n", "a", null, settings))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> new KeyRef("n", "a", "k", null))
          .isExactlyInstanceOf(NullPointerException.class);
    }

    @Test
    void new_kwk_holds_components() {
      var kwk = Kwk.of(filled(32, 1));
      var fields = Fields.of(Map.of());
      var created = new NewKwk(kwk, fields, Optional.of("v1"));
      assertThat(created.kwk()).isSameAs(kwk);
      assertThat(created.fields()).isSameAs(fields);
      assertThat(created.keyVersion()).contains("v1");
      assertThat(created.toString()).contains("Kwk[***]");
    }

    @Test
    void new_kwk_rejects_nulls() {
      var kwk = Kwk.of(filled(32, 1));
      var fields = Fields.of(Map.of());
      var version = Optional.<String>empty();
      assertThatThrownBy(() -> new NewKwk(null, fields, version))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> new NewKwk(kwk, null, version))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> new NewKwk(kwk, fields, null))
          .isExactlyInstanceOf(NullPointerException.class);
    }

    @Test
    void recovered_kwk_holds_components() {
      var kwk = Kwk.of(filled(32, 1));
      var recovered = new RecoveredKwk(kwk, Optional.empty());
      assertThat(recovered.kwk()).isSameAs(kwk);
      assertThat(recovered.keyVersion()).isEmpty();
    }

    @Test
    void recovered_kwk_rejects_nulls() {
      var kwk = Kwk.of(filled(32, 1));
      var version = Optional.<String>empty();
      assertThatThrownBy(() -> new RecoveredKwk(null, version))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> new RecoveredKwk(kwk, null))
          .isExactlyInstanceOf(NullPointerException.class);
    }
  }

  @Nested
  class KeyRefBehaviour {

    private final KeySettings settings = KeySettings.of(Map.of());

    @Test
    void the_four_argument_constructor_has_no_private_key_holder() {
      var ref = new KeyRef("n", "TEST", "k", settings);

      assertThat(ref.privateKeyHolder()).isEmpty();
    }

    @Test
    void the_holder_core_resolved_is_carried() {
      var holder = new NoHolder();

      var ref = new KeyRef("n", "TEST", "k", settings, Optional.of(holder));

      assertThat(ref.privateKeyHolder()).containsSame(holder);
    }

    @Test
    void a_null_holder_is_refused() {
      assertThatThrownBy(() -> new KeyRef("n", "TEST", "k", settings, null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("privateKeyHolder");
    }
  }

  /** A holder that holds nothing, for tests that only carry one. */
  private static final class NoHolder implements PrivateKeyHolder {

    @Override
    public boolean holds(String ref) {
      return false;
    }

    @Override
    public byte[] decapsulate(String keyName, String ref, byte[] ciphertext) {
      throw new UnsupportedOperationException();
    }

    @Override
    public SignatureScheme.Signer signer(
        String signerName, String ref, String alg, byte[] publicKey) {
      throw new UnsupportedOperationException();
    }
  }

  @Nested
  class KeyWrapperDefaults {

    private final KeyWrapper wrapper =
        new KeyWrapper() {
          @Override
          public String alg() {
            return "TEST";
          }

          @Override
          public SuiteHash hash() {
            return SuiteHash.SHA_256;
          }

          @Override
          public NewKwk newKwk(KeyRef key, BindHash bind) {
            return new NewKwk(Kwk.of(filled(32, 1)), Fields.of(Map.of()), Optional.empty());
          }

          @Override
          public RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind) {
            return new RecoveredKwk(Kwk.of(filled(32, 1)), Optional.empty());
          }
        };

    @Test
    void by_default_every_key_can_open() {
      var ref = new KeyRef("n", "TEST", "k", KeySettings.of(Map.of()));

      assertThat(wrapper.canOpen(ref)).isTrue();
    }

    @Test
    void by_default_a_key_is_described_by_nothing_not_even_its_kid() {
      var ref =
          new KeyRef("n", "TEST", "k-2026", KeySettings.of(Map.of("secret", "c2VjcmV0LXZhbHVl")));

      assertThat(wrapper.describe(ref)).isEmpty();
    }

    @Test
    void default_validate_accepts_everything() {
      var ref = new KeyRef("n", "TEST", "k", KeySettings.of(Map.of()));
      assertThat(wrapper.alg()).isEqualTo("TEST");
      wrapper.validate(ref);
      wrapper.validateFields(Fields.of(Map.of()));
      assertThat(wrapper.newKwk(ref, BindHash.of(filled(32, 0))).keyVersion()).isEmpty();
      assertThat(
              wrapper.recoverKwk(ref, Fields.of(Map.of()), BindHash.of(filled(32, 0))).keyVersion())
          .isEmpty();
    }
  }
}
