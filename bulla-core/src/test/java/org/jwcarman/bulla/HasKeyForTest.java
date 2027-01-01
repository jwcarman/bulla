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
import static org.jwcarman.bulla.EngineFixtures.KEM_768;
import static org.jwcarman.bulla.EngineFixtures.OTHER_CTX;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.kem;
import static org.jwcarman.bulla.EngineFixtures.kemWriterOnly;
import static org.jwcarman.bulla.EngineFixtures.plaintext;
import static org.jwcarman.bulla.EngineFixtures.withState;
import static org.jwcarman.bulla.EngineFixtures.writer;
import static org.jwcarman.bulla.HeaderFixtures.slot;

import java.util.List;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.internal.header.Containers;
import org.jwcarman.bulla.internal.header.Slot;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.NewKwk;
import org.jwcarman.bulla.spi.RecoveredKwk;
import org.jwcarman.bulla.spi.SuiteHash;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class HasKeyForTest {

  private static final String LOCAL = ConfigFixtures.LOCAL_ALG;
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig B = ConfigFixtures.local("b");

  private static Header naming(Slot... slots) {
    return Header.fromBytes(Containers.detachedHeader(HeaderFixtures.naming(slots)));
  }

  @Nested
  class When_a_key_matches {

    @Test
    void is_true_for_what_this_instance_sealed() {
      var bulla = builder().key(A).build();
      var header = Ops.seal(bulla, plaintext(10), CTX).header();

      assertThat(bulla.hasKeyFor(header)).isTrue();
    }

    @Test
    void one_matching_slot_among_others_is_enough() {
      var bulla = builder().key(A).build();

      assertThat(bulla.hasKeyFor(naming(slot(LOCAL, "gone"), slot(LOCAL, "a-kid")))).isTrue();
    }

    @Test
    void a_decrypt_only_key_counts() {
      var bulla = builder().key(A).key(withState(B, KeyState.DECRYPT_ONLY)).sealKeys("a").build();

      assertThat(bulla.hasKeyFor(naming(slot(LOCAL, "b-kid")))).isTrue();
    }

    @Test
    void an_equivalent_counts() {
      var bulla =
          builder()
              .keyWrapper(StubKeyWrapper.withEquivalents("ACME-KMS"))
              .key(ConfigFixtures.withEquivalents("a", "ACME-KMS", List.of("west")))
              .build();

      assertThat(bulla.hasKeyFor(naming(slot("ACME-KMS", "west")))).isTrue();
    }

    @Test
    void an_open_only_instance_answers_too() {
      var reader = builder().key(A).openOnly().build();

      assertThat(reader.hasKeyFor(naming(slot(LOCAL, "a-kid")))).isTrue();
    }

    @Test
    void a_kem_key_with_its_private_key_counts() {
      var bulla =
          builder()
              .key(kem("kem", KeyAlgs.ML_KEM_768, KEM_768))
              .signer(writer())
              .sealSigner("writer")
              .build();

      assertThat(bulla.hasKeyFor(naming(slot(KeyAlgs.ML_KEM_768, "kem-kid")))).isTrue();
    }
  }

  @Nested
  class When_no_key_matches {

    @Test
    void is_false_for_a_key_that_is_not_configured() {
      var header = Ops.seal(builder().key(A).build(), plaintext(10), CTX).header();

      assertThat(builder().key(B).build().hasKeyFor(header)).isFalse();
    }

    @Test
    void the_algorithm_must_match_as_well_as_the_kid() {
      var bulla = builder().key(A).build();

      assertThat(bulla.hasKeyFor(naming(slot(KeyAlgs.LOCAL_HKDF_SHA384, "a-kid")))).isFalse();
    }

    @Test
    void a_forbidden_kid_does_not_count() {
      var bulla = builder().key(A).key(B).sealKeys("a").forbidKid("b-kid").build();

      assertThat(bulla.hasKeyFor(naming(slot(LOCAL, "b-kid")))).isFalse();
    }

    @Test
    void a_writer_only_key_does_not_count() {
      var bulla =
          builder()
              .key(kemWriterOnly("kem", KeyAlgs.ML_KEM_768, KEM_768))
              .signer(writer())
              .sealSigner("writer")
              .build();

      assertThat(bulla.hasKeyFor(naming(slot(KeyAlgs.ML_KEM_768, "kem-kid")))).isFalse();
    }
  }

  @Nested
  class It_is_only_a_hint {

    @Test
    void a_matching_key_does_not_mean_the_value_opens() {
      var bulla = builder().key(A).build();
      var envelope = Ops.seal(bulla, plaintext(10), CTX);

      assertThat(bulla.hasKeyFor(envelope.header())).isTrue();
      assertThatThrownBy(() -> Ops.open(bulla, envelope, OTHER_CTX))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void the_key_service_is_never_called() {
      var backend = new ScriptedKeyWrapper();
      var bulla = builder().keyWrapper(backend).key(ScriptedKeyWrapper.key("s")).build();
      var header = naming(slot(ScriptedKeyWrapper.ALG, "s-kid"));

      assertThat(bulla.hasKeyFor(header)).isTrue();
      assertThat(backend.recoveries()).isEmpty();
      assertThat(backend.newKwkCalls()).isZero();
    }

    @Test
    void a_wrapper_that_cannot_say_counts_because_open_would_try_it() {
      var bulla = builder().keyWrapper(new Undecided()).key(A).key(Undecided.KEY).sealKeys("a");

      assertThat(bulla.build().hasKeyFor(naming(slot(Undecided.ALG, "u-kid")))).isTrue();
    }

    @Test
    void a_null_header_is_refused_by_name() {
      var bulla = builder().key(A).build();

      assertThatThrownBy(() -> bulla.hasKeyFor(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("header");
    }
  }

  /** An add-on whose {@code canOpen} is broken. */
  private static final class Undecided implements KeyWrapper {

    static final String ALG = "TEST-UNDECIDED";
    static final KeyConfig KEY = ConfigFixtures.withEquivalents("u", ALG, List.of());

    @Override
    public String alg() {
      return ALG;
    }

    @Override
    public SuiteHash hash() {
      return SuiteHash.SHA_256;
    }

    @Override
    public boolean canOpen(KeyRef key) {
      throw new IllegalStateException("broken");
    }

    @Override
    public NewKwk newKwk(KeyRef key, BindHash bind) {
      throw new UnsupportedOperationException();
    }

    @Override
    public RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind) {
      throw new UnsupportedOperationException();
    }
  }
}
