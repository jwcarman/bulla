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
package org.jwcarman.bulla.pkcs11;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.ProviderException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;
import org.jwcarman.bulla.spi.SuiteHash;

/** The wrapper over in-memory keys: the KDF's exact input, fields, settings and error mapping. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class Pkcs11KeyWrapperTest {

  private static final String PIN = "unit-test-pin-0815";
  private static final KeyRef REF =
      new KeyRef(
          "hsm",
          SoftHsm.ALG,
          "hsm-kid",
          KeySettings.of(
              Map.of(
                  "library", "/opt/hsm/libvendor.so",
                  "slot", "7",
                  "key-label", "bulla-kek",
                  "pin", PIN)));

  /** The bytes 0x40 to 0x5f. */
  private static final byte[] SALT = SoftHsm.range(0x40);

  /** The bytes 0xb0 to 0xcf. */
  private static final BindHash BIND = BindHash.of(SoftHsm.range(0xb0));

  /**
   * HMAC-SHA256 under {@link SoftHsm#KAT_KEY_BYTES} over the SP 800-108 input for {@link #SALT} and
   * {@link #BIND}, computed outside Java (Python's hmac module).
   */
  static final String KAT_KWK = "10505c5a7c6465ca55798583b98f8fe4fd5df3a4c61b2f841ec44112edb1444e";

  /** HMAC-SHA256 with the JDK's own provider, under a key held in memory. */
  static HsmKey localKey(byte[] key) {
    return localKey("HmacSHA256", key);
  }

  /** An HMAC with the JDK's own provider, under a key held in memory. */
  static HsmKey localKey(String algorithm, byte[] key) {
    return message -> {
      var mac = Mac.getInstance(algorithm);
      mac.init(new SecretKeySpec(key, algorithm));
      return mac.doFinal(message);
    };
  }

  /**
   * The KWK for {@code PKCS11-SP800-108-HMAC-SHA384}, computed with the JDK's own {@code
   * Mac("HmacSHA384")} over {@link #expectedInput} and cut to its leftmost 256 bits, independently
   * of the code.
   */
  static byte[] expectedSha384Kwk(byte[] key, byte[] salt, byte[] bind)
      throws GeneralSecurityException {
    var mac = Mac.getInstance("HmacSHA384");
    mac.init(new SecretKeySpec(key, "HmacSHA384"));
    var block = mac.doFinal(expectedInput(SoftHsm.ALG_384, salt, bind));
    return Arrays.copyOf(block, 32);
  }

  /** The SP 800-108 counter-mode input, written out field by field, independently of the code. */
  static byte[] expectedInput(String id, byte[] salt, byte[] bind) {
    var label = "bulla/key1/pkcs11-sp800-108".getBytes(StandardCharsets.US_ASCII);
    var alg = id.getBytes(StandardCharsets.US_ASCII);
    return ByteBuffer.allocate(4 + label.length + 1 + 1 + alg.length + 32 + bind.length + 4)
        .putInt(1)
        .put(label)
        .put((byte) 0x00)
        .put((byte) alg.length)
        .put(alg)
        .put(salt)
        .put(bind)
        .putInt(256)
        .array();
  }

  private static Pkcs11KeyWrapper wrapper(HsmKey key) {
    var wrapper = new Pkcs11KeyWrapper.Sha256(_ -> key, new SecureRandom());
    wrapper.validate(REF);
    return wrapper;
  }

  private static Fields salt(byte[] salt) {
    return Fields.of(Map.of("salt", salt));
  }

  @Test
  void names_its_alg_and_hash() {
    var wrapper = new Pkcs11KeyWrapper.Sha256();

    assertThat(wrapper.alg()).isEqualTo("PKCS11-SP800-108-HMAC-SHA256");
    assertThat(wrapper.hash()).isEqualTo(SuiteHash.SHA_256);
  }

  @Nested
  class Derivation {

    @Test
    void hmacs_exactly_the_sp800_108_counter_mode_input() {
      var inputs = new ArrayList<byte[]>();
      HsmKey recording =
          message -> {
            inputs.add(message);
            return new byte[32];
          };

      wrapper(recording).recoverKwk(REF, salt(SALT), BIND).kwk().close();

      assertThat(inputs).containsExactly(expectedInput(SoftHsm.ALG, SALT, BIND.bytes()));
    }

    @Test
    void matches_the_known_answer() {
      var kwk = wrapper(localKey(SoftHsm.KAT_KEY_BYTES)).recoverKwk(REF, salt(SALT), BIND).kwk();

      assertThat(HexFormat.of().formatHex(kwk.bytes())).isEqualTo(KAT_KWK);
    }

    @Test
    void a_new_kwk_stores_a_fresh_salt_and_recovers() {
      var wrapper = wrapper(localKey(SoftHsm.KAT_KEY_BYTES));
      var first = wrapper.newKwk(REF, BIND);
      var second = wrapper.newKwk(REF, BIND);

      assertThat(first.fields().names()).containsExactly("salt");
      assertThat(first.fields().require("salt")).hasSize(32);
      assertThat(first.fields()).isNotEqualTo(second.fields());
      assertThat(first.keyVersion()).isEmpty();
      var recovered = wrapper.recoverKwk(REF, first.fields(), BIND);
      assertThat(recovered.kwk().bytes()).isEqualTo(first.kwk().bytes());
      assertThat(recovered.keyVersion()).isEmpty();
    }

    @Test
    void another_bind_hash_derives_another_kwk() {
      var wrapper = wrapper(localKey(SoftHsm.KAT_KEY_BYTES));
      var other = BindHash.of(SoftHsm.range(0x10));

      var kwk = wrapper.recoverKwk(REF, salt(SALT), BIND).kwk().bytes();

      assertThat(wrapper.recoverKwk(REF, salt(SALT), other).kwk().bytes()).isNotEqualTo(kwk);
    }
  }

  @Nested
  class Sha384 {

    /** The bytes 0xb0 to 0xdf: a SHA-384 bind hash. */
    private static final BindHash BIND_384 = BindHash.of(SoftHsm.range(0xb0, 48));

    private static final KeyRef REF_384 =
        new KeyRef(REF.name(), SoftHsm.ALG_384, REF.kid(), REF.settings());

    private static Pkcs11KeyWrapper wrapper(HsmKey key) {
      var wrapper = new Pkcs11KeyWrapper.Sha384(_ -> key, new SecureRandom());
      wrapper.validate(REF_384);
      return wrapper;
    }

    @Test
    void names_its_alg_and_hash() {
      var wrapper = new Pkcs11KeyWrapper.Sha384();

      assertThat(wrapper.alg()).isEqualTo("PKCS11-SP800-108-HMAC-SHA384");
      assertThat(wrapper.hash()).isEqualTo(SuiteHash.SHA_384);
    }

    @Test
    void hmacs_exactly_the_sp800_108_counter_mode_input_with_its_own_id() {
      var inputs = new ArrayList<byte[]>();
      HsmKey recording =
          message -> {
            inputs.add(message);
            return new byte[48];
          };

      wrapper(recording).recoverKwk(REF_384, salt(SALT), BIND_384).kwk().close();

      assertThat(inputs).containsExactly(expectedInput(SoftHsm.ALG_384, SALT, BIND_384.bytes()));
    }

    @Test
    void an_hmac_sha256_length_mac_is_refused() {
      var wrapper = wrapper(_ -> new byte[32]);
      var fields = salt(SALT);

      assertThatThrownBy(() -> wrapper.recoverKwk(REF_384, fields, BIND_384))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class)
          .hasRootCauseMessage("the token returned a 32-byte HMAC, not 48 bytes");
    }

    @Test
    void the_kwk_is_the_leftmost_256_bits_of_the_jdk_hmac_sha384() throws GeneralSecurityException {
      var key = localKey("HmacSHA384", SoftHsm.KAT_KEY_384_BYTES);

      var kwk = wrapper(key).recoverKwk(REF_384, salt(SALT), BIND_384).kwk();

      assertThat(kwk.bytes())
          .isEqualTo(expectedSha384Kwk(SoftHsm.KAT_KEY_384_BYTES, SALT, BIND_384.bytes()));
    }
  }

  @Nested
  class Fields_shape {

    private final Pkcs11KeyWrapper wrapper = wrapper(localKey(SoftHsm.KAT_KEY_BYTES));

    @Test
    void accepts_a_32_byte_salt() {
      var fields = salt(SALT);

      wrapper.validateFields(fields);

      assertThat(fields.names()).containsExactly("salt");
    }

    @Test
    void refuses_a_short_salt() {
      var fields = salt(new byte[31]);

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void refuses_another_field_name() {
      var fields = Fields.of(Map.of("blob", SALT));

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void refuses_an_extra_field_before_calling_the_token() {
      var fields = Fields.of(Map.of("salt", SALT, "extra", SALT));

      assertThatThrownBy(() -> wrapper.recoverKwk(REF, fields, BIND))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }
  }

  @Nested
  class Settings {

    @Test
    void refuses_an_unknown_setting_without_opening_the_key() {
      var opened = new AtomicInteger();
      var wrapper =
          new Pkcs11KeyWrapper.Sha256(
              _ -> {
                opened.incrementAndGet();
                return localKey(SoftHsm.KAT_KEY_BYTES);
              },
              new SecureRandom());
      var ref =
          new KeyRef("hsm", SoftHsm.ALG, "hsm-kid", KeySettings.of(Map.of("slot-label", "x")));

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(BullaConfigurationException.class)
          .hasMessage("unknown setting for key hsm: slot-label");
      assertThat(opened).hasValue(0);
    }

    @Test
    void validate_opens_the_key_once() {
      var opened = new AtomicInteger();
      var wrapper =
          new Pkcs11KeyWrapper.Sha256(
              _ -> {
                opened.incrementAndGet();
                return localKey(SoftHsm.KAT_KEY_BYTES);
              },
              new SecureRandom());

      wrapper.validate(REF);
      wrapper.validate(REF);
      wrapper.newKwk(REF, BIND).kwk().close();

      assertThat(opened).hasValue(1);
      assertThat(wrapper).hasToString("Pkcs11KeyWrapper[1 keys]");
    }

    @Test
    void describe_shows_kid_slot_and_key_label_but_never_the_pin_or_library() {
      var description = new Pkcs11KeyWrapper.Sha256().describe(REF);

      assertThat(description).isEqualTo("kid hsm-kid, slot 7, key-label bulla-kek");
      assertThat(description).doesNotContain(PIN, "libvendor");
    }
  }

  @Nested
  class Token_failures {

    @Test
    void a_failing_token_call_is_unavailable_and_never_reopens_the_key() {
      var opened = new AtomicInteger();
      var calls = new AtomicInteger();
      HsmKey flaky =
          message -> {
            if (calls.incrementAndGet() == 1) {
              throw new GeneralSecurityException("CKR_DEVICE_ERROR");
            }
            return localKey(SoftHsm.KAT_KEY_BYTES).hmac(message);
          };
      var wrapper =
          new Pkcs11KeyWrapper.Sha256(
              _ -> {
                opened.incrementAndGet();
                return flaky;
              },
              new SecureRandom());
      wrapper.validate(REF);
      var fields = salt(SALT);

      assertThatThrownBy(() -> wrapper.recoverKwk(REF, fields, BIND))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class)
          .hasRootCauseMessage("CKR_DEVICE_ERROR");
      var kwk = wrapper.recoverKwk(REF, fields, BIND).kwk();

      assertThat(HexFormat.of().formatHex(kwk.bytes())).isEqualTo(KAT_KWK);
      assertThat(opened).hasValue(1);
    }

    @Test
    void a_short_mac_is_unavailable_and_never_padded() {
      var wrapper = wrapper(_ -> new byte[31]);
      var fields = salt(SALT);

      assertThatThrownBy(() -> wrapper.recoverKwk(REF, fields, BIND))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class)
          .hasRootCauseMessage("the token returned a 31-byte HMAC, not 32 bytes");
    }

    @Test
    void an_empty_mac_is_unavailable() {
      var wrapper = wrapper(_ -> new byte[0]);

      assertThatThrownBy(() -> wrapper.newKwk(REF, BIND))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class)
          .hasRootCauseMessage("the token returned a 0-byte HMAC, not 32 bytes");
    }

    @Test
    void a_provider_exception_is_unavailable() {
      var wrapper =
          wrapper(_ -> {
            throw new ProviderException("doFinal() failed");
          });

      assertThatThrownBy(() -> wrapper.newKwk(REF, BIND))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class);
    }

    @Test
    void a_key_that_never_passed_validate_is_unusable() {
      var wrapper =
          new Pkcs11KeyWrapper.Sha256(_ -> localKey(SoftHsm.KAT_KEY_BYTES), new SecureRandom());

      assertThatThrownBy(() -> wrapper.newKwk(REF, BIND))
          .isExactlyInstanceOf(KeyUnusableException.class)
          .hasMessage("key 'hsm' is unusable");
    }

    @Test
    void messages_never_carry_the_pin() {
      var wrapper =
          wrapper(_ -> {
            throw new GeneralSecurityException("CKR_DEVICE_ERROR");
          });
      List<Throwable> chain = new ArrayList<>();

      try {
        wrapper.newKwk(REF, BIND);
      } catch (KeyServiceUnavailableException e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
          chain.add(t);
        }
      }

      assertThat(chain).isNotEmpty().allSatisfy(t -> assertThat(t).hasMessageNotContaining(PIN));
    }
  }
}
