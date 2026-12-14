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

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyStoreException;
import java.security.Provider;
import java.security.ProviderException;
import java.security.Security;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;

/** The settings checks, finding the key, and recovery from a lost key, without a token. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class TokenKeyTest {

  private static final String PIN = "token-key-test-pin-31337";

  private static KeyRef ref(String setting, String value) {
    var settings =
        new HashMap<>(
            Map.of(
                "library", "/nonexistent/bulla/libpkcs11.so",
                "slot", "0",
                "key-label", "bulla-kek",
                "pin", PIN));
    settings.put(setting, value);
    return new KeyRef("hsm", SoftHsm.ALG, "hsm-kid", KeySettings.of(settings));
  }

  @Test
  void refuses_a_slot_that_is_not_a_number() {
    var ref = ref("slot", "0\nlibrary = /tmp/other.so");

    assertThatThrownBy(() -> TokenKey.open(ref, Prf.HMAC_SHA256))
        .isInstanceOf(BullaConfigurationException.class)
        .hasMessage("key setting slot must be a PKCS#11 slot id: a decimal number");
  }

  @Test
  void refuses_a_library_with_a_control_character() {
    var ref = ref("library", "/opt/hsm/lib.so\nslot = 9");

    assertThatThrownBy(() -> TokenKey.open(ref, Prf.HMAC_SHA256))
        .isInstanceOf(BullaConfigurationException.class)
        .hasMessage("key setting library contains a control character, $, \" or #");
  }

  @Test
  void refuses_a_library_with_a_property_reference() {
    var ref = ref("library", "${java.home}/lib/libpkcs11.so");

    assertThatThrownBy(() -> TokenKey.open(ref, Prf.HMAC_SHA256))
        .isInstanceOf(BullaConfigurationException.class)
        .hasMessage("key setting library contains a control character, $, \" or #");
  }

  @Test
  void refuses_a_missing_library() {
    var ref = ref("slot", "0");

    assertThatThrownBy(() -> TokenKey.open(ref, Prf.HMAC_SHA256))
        .isInstanceOf(BullaConfigurationException.class)
        .hasMessage("the PKCS#11 library could not be loaded, or its slot 0 opened")
        .hasStackTraceContaining("/nonexistent/bulla/libpkcs11.so");
  }

  @Test
  void refuses_a_jdk_without_the_provider() {
    var ref = ref("slot", "0");

    assertThatThrownBy(() -> TokenKey.open(ref, Prf.HMAC_SHA256, "NoSuchPkcs11Provider"))
        .isInstanceOf(BullaConfigurationException.class)
        .hasMessage("the JDK has no NoSuchPkcs11Provider provider (module jdk.crypto.cryptoki)");
  }

  @Test
  void requires_every_setting() {
    var ref = new KeyRef("hsm", SoftHsm.ALG, "hsm-kid", KeySettings.of(Map.of("slot", "0")));

    assertThatThrownBy(() -> TokenKey.open(ref, Prf.HMAC_SHA256))
        .isInstanceOf(BullaConfigurationException.class)
        .hasMessage("missing required key setting: library");
  }

  @Nested
  class Finding_the_key {

    @Test
    void a_provider_without_a_pkcs11_key_store_is_a_clear_error() {
      var provider = Security.getProvider("SunJCE");

      assertThatThrownBy(() -> TokenKey.find(provider, "bulla-kek", PIN))
          .isInstanceOf(BullaConfigurationException.class)
          .hasMessage("could not log in to the token or read its keys")
          .hasCauseInstanceOf(KeyStoreException.class);
    }

    @Test
    void a_device_error_while_finding_is_a_clear_error() {
      var provider = new FailingProvider();

      assertThatThrownBy(() -> TokenKey.find(provider, "bulla-kek", PIN))
          .isInstanceOf(BullaConfigurationException.class)
          .hasMessage("could not log in to the token or read its keys")
          .hasCauseInstanceOf(ProviderException.class);
    }
  }

  @Nested
  class Recovery {

    private final AtomicLong now = new AtomicLong();
    private final Deque<Object> found = new ArrayDeque<>();
    private final AtomicInteger finds = new AtomicInteger();

    /** A key the JDK's HMAC refuses, as the token refuses a key whose handle was lost. */
    private static final SecretKey LOST = new LostKey();

    private static final SecretKey GOOD = new SecretKeySpec(SoftHsm.KAT_KEY_BYTES, "HmacSHA256");

    /** Each find returns, or throws, the next of {@code results}. */
    private TokenKey key(Object... results) {
      found.addAll(List.of(results));
      return new TokenKey(
          Security.getProvider("SunJCE"),
          Prf.HMAC_SHA256,
          () -> {
            finds.incrementAndGet();
            var next = found.removeFirst();
            if (next instanceof BullaConfigurationException e) {
              throw e;
            }
            return (SecretKey) next;
          },
          now::get);
    }

    private void later(Duration duration) {
      now.addAndGet(duration.toNanos());
    }

    @Test
    void a_lost_key_fails_once_then_is_found_again_on_the_same_provider() throws Exception {
      var key = key(LOST, GOOD);
      var message = new byte[1];

      assertThatThrownBy(() -> key.hmac(message)).isInstanceOf(InvalidKeyException.class);
      assertThat(key.hmac(message)).hasSize(32);
      assertThat(key.hmac(message)).hasSize(32);
      assertThat(finds).hasValue(2);
    }

    @Test
    void a_failure_with_a_key_another_call_already_replaced_keeps_the_new_key() throws Exception {
      var racing = new RacingKey();
      var key = key(racing, GOOD);
      var message = new byte[1];
      var replaced = new AtomicInteger();
      racing.meanwhile =
          () -> {
            // Another call fails with the same key and finds the new one first.
            assertThatThrownBy(() -> key.hmac(message)).isInstanceOf(InvalidKeyException.class);
            replaced.set(key.hmac(message).length);
          };

      assertThatThrownBy(() -> key.hmac(message)).isInstanceOf(InvalidKeyException.class);
      assertThat(replaced).hasValue(32);
      assertThat(key.hmac(message)).hasSize(32);
      assertThat(finds).hasValue(2);
    }

    @Test
    void a_failed_login_is_remembered_and_tried_again_once_the_interval_passes() throws Exception {
      var failed = new BullaConfigurationException("could not log in", new IOException());
      var key = key(LOST, failed, GOOD);
      var message = new byte[1];
      assertThatThrownBy(() -> key.hmac(message)).isInstanceOf(InvalidKeyException.class);

      assertThatThrownBy(() -> key.hmac(message))
          .isExactlyInstanceOf(GeneralSecurityException.class)
          .hasMessage("the key could not be found again on the token");
      later(TokenKey.RETRY_AFTER.minusSeconds(1));
      assertThatThrownBy(() -> key.hmac(message))
          .hasMessage("the key could not be found again on the token; next attempt within 30 s")
          .hasCause(failed);
      assertThat(finds).hasValue(2);
      later(Duration.ofSeconds(1));

      assertThat(key.hmac(message)).hasSize(32);
      assertThat(finds).hasValue(3);
    }

    @Test
    void a_refused_pin_is_never_tried_again() {
      var refused =
          new BullaConfigurationException(
              "the token refused the pin", new IOException(new Exception("CKR_PIN_INCORRECT")));
      var key = key(LOST, refused, GOOD);
      var message = new byte[1];
      assertThatThrownBy(() -> key.hmac(message)).isInstanceOf(InvalidKeyException.class);
      assertThatThrownBy(() -> key.hmac(message))
          .isExactlyInstanceOf(GeneralSecurityException.class);
      later(Duration.ofDays(1));

      assertThatThrownBy(() -> key.hmac(message))
          .hasMessage("the token refused the pin; fix it and restart")
          .hasCause(refused);
      assertThat(finds).hasValue(2);
    }

    @Test
    void a_locked_pin_is_never_tried_again() {
      var locked = new BullaConfigurationException("locked", new Exception("CKR_PIN_LOCKED"));
      var key = key(LOST, locked, GOOD);
      var message = new byte[1];
      assertThatThrownBy(() -> key.hmac(message)).isInstanceOf(InvalidKeyException.class);
      assertThatThrownBy(() -> key.hmac(message))
          .isExactlyInstanceOf(GeneralSecurityException.class);
      later(Duration.ofDays(1));

      assertThatThrownBy(() -> key.hmac(message))
          .hasMessage("the token refused the pin; fix it and restart");
      assertThat(finds).hasValue(2);
    }
  }

  /** A secret key with no key data, which the JDK's HMAC refuses. */
  private static final class LostKey implements SecretKey {

    private static final long serialVersionUID = 1L;

    @Override
    public String getAlgorithm() {
      return "HmacSHA256";
    }

    @Override
    public String getFormat() {
      return "RAW";
    }

    @Override
    public byte[] getEncoded() {
      return null;
    }
  }

  /** Work that runs while a call is using a key. */
  @FunctionalInterface
  private interface Meanwhile {
    void run() throws GeneralSecurityException;
  }

  /** A lost key that, the first time the HMAC reads it, lets another call run first. */
  private static final class RacingKey implements SecretKey {

    private static final long serialVersionUID = 1L;

    private transient Meanwhile meanwhile;

    @Override
    public String getAlgorithm() {
      return "HmacSHA256";
    }

    @Override
    public String getFormat() {
      return "RAW";
    }

    @Override
    public byte[] getEncoded() {
      var first = meanwhile;
      meanwhile = null;
      if (first != null) {
        try {
          first.run();
        } catch (GeneralSecurityException e) {
          throw new AssertionError(e);
        }
      }
      return null;
    }
  }

  /** A provider whose every service fails as SunPKCS11 does on a device error. */
  private static final class FailingProvider extends Provider {

    private static final long serialVersionUID = 1L;

    FailingProvider() {
      super("Failing", "1", "fails like a broken token");
    }

    @Override
    public synchronized Service getService(String type, String algorithm) {
      return new Service(this, type, algorithm, "none", null, null) {
        @Override
        public Object newInstance(Object parameter) {
          throw new ProviderException("CKR_DEVICE_ERROR");
        }
      };
    }
  }
}
