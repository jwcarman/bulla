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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.util.Optional;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SignerConfigTest {

  private static KeyPair keys;

  @BeforeAll
  static void generateKeyPair() throws NoSuchAlgorithmException {
    keys = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
  }

  private static SignerConfig config(String alg) {
    return new SignerConfig(
        "billing", "signer-1", alg, keys.getPublic(), Optional.of(keys.getPrivate()));
  }

  @Nested
  class Construction {

    @ParameterizedTest
    @ValueSource(strings = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
    void accepts_every_known_algorithm(String alg) {
      var config = config(alg);

      assertThat(config.name()).isEqualTo("billing");
      assertThat(config.sid()).isEqualTo("signer-1");
      assertThat(config.alg()).isEqualTo(alg);
      assertThat(config.publicKey()).isSameAs(keys.getPublic());
      assertThat(config.privateKey()).containsSame(keys.getPrivate());
    }

    @Test
    void accepts_a_verify_only_signer_without_a_private_key() {
      var config =
          new SignerConfig("billing", "signer-1", "ML-DSA-65", keys.getPublic(), Optional.empty());

      assertThat(config.privateKey()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"ML-DSA", "ML-DSA-99", "RSA", ""})
    void refuses_an_unknown_algorithm(String alg) {
      assertThatThrownBy(() -> config(alg))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage("signer alg must be one of ML-DSA-44, ML-DSA-65, ML-DSA-87");
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 2, 3, 4})
    void refuses_a_null_component(int index) {
      var name = index == 0 ? null : "billing";
      var sid = index == 1 ? null : "signer-1";
      var alg = index == 2 ? null : "ML-DSA-65";
      var publicKey = index == 3 ? null : keys.getPublic();
      var privateKey = index == 4 ? null : Optional.of(keys.getPrivate());

      assertThatThrownBy(() -> new SignerConfig(name, sid, alg, publicKey, privateKey))
          .isExactlyInstanceOf(NullPointerException.class);
    }
  }

  @Nested
  class To_string {

    @Test
    void omits_both_keys() {
      assertThat(config("ML-DSA-65"))
          .hasToString("SignerConfig[name=billing, sid=signer-1, alg=ML-DSA-65]");
    }
  }
}
