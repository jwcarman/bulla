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
package org.jwcarman.bulla.test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.Opened;
import org.jwcarman.bulla.Opener;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.error.RefusedException;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class TestBullaTest {

  private static final Kind<String, String> NOTE =
      Kind.ofString("test.note", String.class).context("id", id -> id);

  @Nested
  class Create {

    private final TestBulla test = TestBulla.create();

    @Test
    void seals_and_opens_with_no_configuration() {
      Bulla bulla = test.bulla();
      Envelope envelope = bulla.sealer(NOTE).seal("1", "v");
      Opened<String> opened = bulla.opener(NOTE).open("1", envelope);
      assertThat(opened.value()).isEqualTo("v");
      assertThat(opened.staleness()).isInstanceOf(Staleness.Current.class);
    }

    @Test
    void writes_unsigned_values() {
      Bulla bulla = test.bulla();
      Envelope envelope = bulla.sealer(NOTE).seal("1", "v");
      assertThat(bulla.opener(NOTE).open("1", envelope).provenance())
          .isInstanceOf(Provenance.Unsigned.class);
    }

    @Test
    void bulla_returns_the_same_instance() {
      assertThat(test.bulla()).isSameAs(test.bulla());
    }

    @Test
    void reports_the_test_deployment() {
      assertThat(test.bulla().summary().header().deployment()).isEqualTo("test");
    }

    @Test
    void each_kit_has_its_own_keys() {
      Envelope envelope = test.bulla().sealer(NOTE).seal("1", "v");
      Opener<String, String> other = TestBulla.create().bulla().opener(NOTE);
      assertThatThrownBy(() -> other.open("1", envelope))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void starts_with_nothing_heard() {
      assertThat(test.staleListener().staleReads()).isEmpty();
      assertThat(test.staleListener().refreshLeftovers()).isEmpty();
    }
  }
}
