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
import static org.jwcarman.bulla.EngineFixtures.CTX;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.plaintext;

import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class DetachedEnvelopeTest {

  private final Bulla bulla = builder().key(ConfigFixtures.local("a")).build();

  @Test
  void body_is_copied_in_and_out() {
    DetachedEnvelope sealed = Ops.sealDetached(bulla, plaintext(10), CTX);
    byte[] input = sealed.body();
    DetachedEnvelope pair = new DetachedEnvelope(sealed.header(), input);

    input[10] ^= 1;
    byte[] out = pair.body();
    out[10] ^= 1;

    assertThat(pair).isEqualTo(sealed);
  }

  @Test
  void equality_is_by_content() {
    DetachedEnvelope sealed = Ops.sealDetached(bulla, plaintext(10), CTX);
    DetachedEnvelope same = new DetachedEnvelope(sealed.header(), sealed.body());
    byte[] other = sealed.body();
    other[other.length - 1] ^= 1;

    assertThat(same).isEqualTo(sealed).hasSameHashCodeAs(sealed);
    assertThat(new DetachedEnvelope(sealed.header(), other)).isNotEqualTo(sealed);
  }

  @Test
  void to_string_hides_the_bytes() {
    DetachedEnvelope sealed = Ops.sealDetached(bulla, plaintext(10), CTX);

    assertThat(sealed.toString()).startsWith("DetachedEnvelope[").doesNotContain("bulla1.");
    assertThat(sealed.toString()).contains(sealed.body().length + " bytes");
  }

  @Test
  void nulls_are_rejected() {
    DetachedHeader header = Ops.sealDetached(bulla, plaintext(10), CTX).header();

    assertThatThrownBy(() -> new DetachedEnvelope(null, new byte[0]))
        .isInstanceOf(NullPointerException.class);
    assertThatThrownBy(() -> new DetachedEnvelope(header, null))
        .isInstanceOf(NullPointerException.class);
  }
}
