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
package org.jwcarman.bulla.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class IdentityTest {

  private static final IdentityKey CURRENT =
      IdentityKey.signing("vault-2026", "ML-DSA-65", new byte[] {1}, new byte[] {2});
  private static final IdentityKey EARLIER =
      IdentityKey.verifying("vault-2025", "ML-DSA-65", new byte[] {3});

  @Test
  void keeps_its_name_and_keys_in_order() {
    var identity = Identity.of("vault", CURRENT, EARLIER);

    assertThat(identity.name()).isEqualTo("vault");
    assertThat(identity.keys()).containsExactly(CURRENT, EARLIER);
  }

  @Test
  void copies_the_list() {
    var keys = new ArrayList<>(List.of(CURRENT));
    var identity = new Identity("vault", keys);

    keys.add(EARLIER);

    assertThat(identity.keys()).containsExactly(CURRENT);
    var held = identity.keys();
    assertThatThrownBy(held::clear).isInstanceOf(UnsupportedOperationException.class);
  }

  @Test
  void refuses_an_empty_key_list() {
    var none = List.<IdentityKey>of();

    assertThatThrownBy(() -> new Identity("vault", none))
        .isExactlyInstanceOf(IllegalArgumentException.class)
        .hasMessage("identity 'vault' has no keys");
  }

  @Test
  void refuses_a_null_name_or_list() {
    var keys = List.of(CURRENT);

    assertThatThrownBy(() -> new Identity(null, keys))
        .isExactlyInstanceOf(NullPointerException.class)
        .hasMessage("name");
    assertThatThrownBy(() -> new Identity("vault", null))
        .isExactlyInstanceOf(NullPointerException.class)
        .hasMessage("keys");
  }

  @Test
  void equal_names_and_keys_are_equal() {
    var copy =
        Identity.of(
            "vault",
            IdentityKey.signing("vault-2026", "ML-DSA-65", new byte[] {1}, new byte[] {2}),
            IdentityKey.verifying("vault-2025", "ML-DSA-65", new byte[] {3}));

    assertThat(copy).isEqualTo(Identity.of("vault", CURRENT, EARLIER));
  }

  @Test
  void never_prints_key_material() {
    assertThat(Identity.of("vault", CURRENT))
        .hasToString("Identity[name=vault, keys=[IdentityKey[sid=vault-2026, alg=ML-DSA-65]]]");
  }
}
