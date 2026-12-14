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

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;

/** The settings checks that refuse a key before any PKCS#11 library is loaded. */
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

    assertThatThrownBy(() -> TokenKey.open(ref))
        .isInstanceOf(BullaConfigurationException.class)
        .hasMessage("key setting slot must be a PKCS#11 slot id: a decimal number");
  }

  @Test
  void refuses_a_library_with_a_control_character() {
    var ref = ref("library", "/opt/hsm/lib.so\nslot = 9");

    assertThatThrownBy(() -> TokenKey.open(ref))
        .isInstanceOf(BullaConfigurationException.class)
        .hasMessage("key setting library contains a control character");
  }

  @Test
  void refuses_a_missing_library() {
    var ref = ref("slot", "0");

    assertThatThrownBy(() -> TokenKey.open(ref))
        .isInstanceOf(BullaConfigurationException.class)
        .hasMessage("the PKCS#11 library could not be loaded, or its slot 0 opened")
        .hasStackTraceContaining("/nonexistent/bulla/libpkcs11.so");
  }

  @Test
  void refuses_a_jdk_without_the_provider() {
    var ref = ref("slot", "0");

    assertThatThrownBy(() -> TokenKey.open(ref, "NoSuchPkcs11Provider"))
        .isInstanceOf(BullaConfigurationException.class)
        .hasMessage("the JDK has no NoSuchPkcs11Provider provider (module jdk.crypto.cryptoki)");
  }

  @Test
  void requires_every_setting() {
    var ref = new KeyRef("hsm", SoftHsm.ALG, "hsm-kid", KeySettings.of(Map.of("slot", "0")));

    assertThatThrownBy(() -> TokenKey.open(ref))
        .isInstanceOf(BullaConfigurationException.class)
        .hasMessage("missing required key setting: library");
  }
}
