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
import static org.junit.jupiter.api.Named.named;
import static org.jwcarman.bulla.EngineFixtures.CTX;
import static org.jwcarman.bulla.EngineFixtures.KEM_768;
import static org.jwcarman.bulla.EngineFixtures.OTHER_CTX;
import static org.jwcarman.bulla.EngineFixtures.assertOpenFails;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.ScriptedKeyWrapper.Outcome.BROKEN;
import static org.jwcarman.bulla.ScriptedKeyWrapper.Outcome.GENERIC;
import static org.jwcarman.bulla.ScriptedKeyWrapper.Outcome.RECOVER;
import static org.jwcarman.bulla.ScriptedKeyWrapper.Outcome.UNAVAILABLE;
import static org.jwcarman.bulla.ScriptedKeyWrapper.Outcome.UNUSABLE;
import static org.jwcarman.bulla.ScriptedKeyWrapper.Outcome.WRONG_KWK;

import java.util.List;
import java.util.function.Function;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.ScriptedKeyWrapper.Outcome;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.error.BullaException;
import org.jwcarman.bulla.error.KeyServiceUnavailableException;
import org.jwcarman.bulla.error.KeyUnusableException;
import org.jwcarman.bulla.internal.header.Field;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SlotSelectionTest {

  private static final byte[] PLAINTEXT = {1, 2, 3};
  private static final KeyConfig LOCAL = ConfigFixtures.local("a");
  private static final KeyConfig S1 = ScriptedKeyWrapper.key("s1");
  private static final KeyConfig S2 = ScriptedKeyWrapper.key("s2");

  /** Seals with two scripted keys, s1 then s2. */
  private static byte[] sealTwoScripted() {
    return Ops.seal(
            builder()
                .key(S1)
                .key(S2)
                .sealKeys("s1", "s2")
                .keyWrapper(new ScriptedKeyWrapper())
                .build(),
            PLAINTEXT,
            CTX)
        .bytes();
  }

  /** An opener configured with s1 and s2 on the given backend. */
  private static Bulla scriptedOpener(ScriptedKeyWrapper backend) {
    return builder().key(S1).key(S2).sealKeys("s1").keyWrapper(backend).build();
  }

  @Nested
  class Choosing_a_slot {

    @Test
    void opens_with_either_key_of_a_two_slot_envelope() {
      var scripted = ScriptedKeyWrapper.key("s");
      byte[] envelope =
          Ops.seal(
                  builder()
                      .key(LOCAL)
                      .key(scripted)
                      .sealKeys("a", "s")
                      .keyWrapper(new ScriptedKeyWrapper())
                      .build(),
                  PLAINTEXT,
                  CTX)
              .bytes();
      var localOnly = builder().key(LOCAL).build();
      var scriptedOnly = builder().key(scripted).keyWrapper(new ScriptedKeyWrapper()).build();

      var byLocal = Ops.open(localOnly, Envelope.fromBytes(envelope), CTX);
      var byScripted = Ops.open(scriptedOnly, Envelope.fromBytes(envelope), CTX);

      assertThat(byLocal.value()).isEqualTo(PLAINTEXT);
      assertThat(byLocal.openedBy().keyName()).isEqualTo("a");
      assertThat(byScripted.value()).isEqualTo(PLAINTEXT);
      assertThat(byScripted.openedBy().keyName()).isEqualTo("s");
    }

    @Test
    void the_first_usable_slot_in_header_order_is_tried_first() {
      byte[] envelope = sealTwoScripted();
      var backend = new ScriptedKeyWrapper();

      Opened<byte[]> opened = Ops.open(scriptedOpener(backend), Envelope.fromBytes(envelope), CTX);

      assertThat(opened.openedBy().keyName()).isEqualTo("s1");
      assertThat(backend.recoveries()).containsExactly("s1");
    }

    @Test
    void falls_through_when_first_slot_backend_is_unavailable() {
      byte[] envelope = sealTwoScripted();
      var backend = new ScriptedKeyWrapper().script("s1", UNAVAILABLE);

      Opened<byte[]> opened = Ops.open(scriptedOpener(backend), Envelope.fromBytes(envelope), CTX);

      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.openedBy().keyName()).isEqualTo("s2");
      assertThat(backend.recoveries()).containsExactly("s1", "s2");
    }

    static Stream<Outcome> firstSlotFailures() {
      return Stream.of(UNAVAILABLE, UNUSABLE, GENERIC, BROKEN, WRONG_KWK);
    }

    @ParameterizedTest
    @MethodSource("firstSlotFailures")
    void any_failure_of_the_first_slot_falls_through_to_the_next(Outcome failure) {
      byte[] envelope = sealTwoScripted();
      var backend = new ScriptedKeyWrapper().script("s1", failure);

      Opened<byte[]> opened = Ops.open(scriptedOpener(backend), Envelope.fromBytes(envelope), CTX);

      assertThat(opened.openedBy().keyName()).isEqualTo("s2");
      assertThat(backend.recoveries()).containsExactly("s1", "s2");
    }
  }

  @Nested
  class When_no_slot_opens {

    @Test
    void unavailable_on_every_slot_throws_key_service_unavailable() {
      byte[] envelope = sealTwoScripted();
      var backend = new ScriptedKeyWrapper().script("s1", UNAVAILABLE).script("s2", UNAVAILABLE);
      var opener = scriptedOpener(backend);

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      assertThatThrownBy(() -> Ops.open(opener, envelopeEnv, CTX))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class)
          .hasMessageContaining("'s2'");
      assertThat(backend.recoveries()).containsExactly("s1", "s2");
    }

    static Stream<Arguments> backendFailures() {
      return Stream.of(
          Arguments.of(UNUSABLE, UNAVAILABLE, KeyServiceUnavailableException.class),
          Arguments.of(UNAVAILABLE, UNUSABLE, KeyUnusableException.class),
          Arguments.of(UNUSABLE, UNUSABLE, KeyUnusableException.class));
    }

    @ParameterizedTest
    @MethodSource("backendFailures")
    void without_a_generic_failure_the_last_backend_failure_surfaces(
        Outcome first, Outcome second, Class<? extends BullaException> expected) {
      byte[] envelope = sealTwoScripted();
      var opener =
          scriptedOpener(new ScriptedKeyWrapper().script("s1", first).script("s2", second));

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      assertThatThrownBy(() -> Ops.open(opener, envelopeEnv, CTX))
          .isExactlyInstanceOf(expected)
          .hasMessageContaining("'s2'");
    }

    static Stream<Arguments> genericFailures() {
      return Stream.of(
          Arguments.of(GENERIC, UNAVAILABLE),
          Arguments.of(UNAVAILABLE, GENERIC),
          Arguments.of(UNUSABLE, BROKEN),
          Arguments.of(BROKEN, BROKEN));
    }

    @ParameterizedTest
    @MethodSource("genericFailures")
    void any_generic_failure_makes_the_whole_open_generic(Outcome first, Outcome second) {
      byte[] envelope = sealTwoScripted();
      var opener =
          scriptedOpener(new ScriptedKeyWrapper().script("s1", first).script("s2", second));

      assertOpenFails(opener, envelope, CTX);
    }

    @Test
    void a_writer_only_ml_kem_key_is_unusable_for_opening() {
      var full = EngineFixtures.kem("kem", "ML-KEM-768-SHA256", KEM_768);
      var writerOnly = EngineFixtures.kemWriterOnly("kem", "ML-KEM-768-SHA256", KEM_768);
      var signers = EngineFixtures.writer();
      byte[] envelope =
          Ops.seal(builder().key(full).signer(signers).sealSigner("writer").build(), PLAINTEXT, CTX)
              .bytes();
      var opener = builder().key(writerOnly).signer(signers).sealSigner("writer").build();

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      assertThatThrownBy(() -> Ops.open(opener, envelopeEnv, CTX))
          .isExactlyInstanceOf(KeyUnusableException.class)
          .hasMessageContaining("'kem'");
    }
  }

  @Nested
  class Garbage_and_foreign_slots {

    @Test
    void garbage_slot_naming_configured_key_fails_generically_within_8_calls() {
      List<KeyConfig> keys =
          IntStream.rangeClosed(1, 8).mapToObj(i -> ScriptedKeyWrapper.key("k" + i)).toList();
      String[] names = keys.stream().map(KeyConfig::name).toArray(String[]::new);
      var sealing = builder().keyWrapper(new ScriptedKeyWrapper()).sealKeys(names);
      keys.forEach(sealing::key);
      byte[] garbage =
          Envelopes.withSlots(
              Ops.seal(sealing.build(), PLAINTEXT, CTX).bytes(),
              slots -> slots.stream().map(slot -> Envelopes.withEk(slot, new byte[48])).toList());
      var backend = new ScriptedKeyWrapper();
      var opening = builder().keyWrapper(backend).sealKeys("k1");
      keys.forEach(opening::key);
      var opener = opening.build();

      assertOpenFails(opener, garbage, CTX);
      assertThat(backend.recoveries()).hasSize(8);
    }

    @Test
    void a_slot_with_malformed_fields_fails_without_a_backend_call() {
      byte[] envelope =
          Envelopes.withSlots(
              sealTwoScripted(),
              slots ->
                  slots.stream()
                      .map(
                          slot -> Envelopes.withFields(slot, List.of(new Field("id", new byte[5]))))
                      .toList());
      var backend = new ScriptedKeyWrapper().script("s2", UNAVAILABLE);
      var opener = scriptedOpener(backend);

      assertOpenFails(opener, envelope, CTX);
      assertThat(backend.recoveries()).isEmpty();
    }

    @Test
    void a_tampered_slot_fails_even_when_another_slot_unwraps() {
      byte[] envelope =
          Envelopes.withSlots(
              sealTwoScripted(),
              slots -> Envelopes.replace(slots, 0, Envelopes.withEk(slots.get(0), new byte[48])));
      var backend = new ScriptedKeyWrapper();
      var opener = scriptedOpener(backend);

      assertOpenFails(opener, envelope, CTX);
      assertThat(backend.recoveries()).containsExactly("s1", "s2");
    }

    @Test
    void unwrapped_slot_with_bad_mac_does_not_fall_through() {
      byte[] envelope = sealTwoScripted();
      var backend = new ScriptedKeyWrapper();
      var opener = scriptedOpener(backend);

      assertOpenFails(opener, envelope, OTHER_CTX);
      assertThat(backend.recoveries()).containsExactly("s1");
    }

    @Test
    void foreign_slot_is_ignored_and_still_authenticated() {
      var foreign = ScriptedKeyWrapper.key("f");
      byte[] envelope =
          Ops.seal(
                  builder()
                      .key(LOCAL)
                      .key(foreign)
                      .sealKeys("f", "a")
                      .keyWrapper(new ScriptedKeyWrapper())
                      .build(),
                  PLAINTEXT,
                  CTX)
              .bytes();
      var opener = builder().key(LOCAL).build();
      byte[] tampered =
          Envelopes.withSlots(
              envelope,
              slots ->
                  Envelopes.replace(
                      slots,
                      0,
                      Envelopes.withEk(slots.get(0), Envelopes.flip(slots.get(0).ek(), 3))));

      assertThat(Ops.open(opener, Envelope.fromBytes(envelope), CTX).value()).isEqualTo(PLAINTEXT);
      assertOpenFails(opener, tampered, CTX);
    }

    @Test
    void removing_a_slot_is_detected() {
      var foreign = ScriptedKeyWrapper.key("f");
      byte[] envelope =
          Ops.seal(
                  builder()
                      .key(LOCAL)
                      .key(foreign)
                      .sealKeys("a", "f")
                      .keyWrapper(new ScriptedKeyWrapper())
                      .build(),
                  PLAINTEXT,
                  CTX)
              .bytes();
      var opener = builder().key(LOCAL).build();
      byte[] stripped = Envelopes.withSlots(envelope, slots -> List.of(slots.get(0)));

      assertOpenFails(opener, stripped, CTX);
    }

    @Test
    void reordering_slots_is_detected() {
      byte[] reordered =
          Envelopes.withSlots(sealTwoScripted(), slots -> List.of(slots.get(1), slots.get(0)));
      var opener = scriptedOpener(new ScriptedKeyWrapper());

      assertOpenFails(opener, reordered, CTX);
    }

    static Stream<Named<Function<ScriptedKeyWrapper, Bulla>>> openersWithoutAUsableSlot() {
      return Stream.of(
          named(
              "the key is not configured",
              backend ->
                  builder().key(ScriptedKeyWrapper.key("other")).keyWrapper(backend).build()),
          named(
              "the kid is forbidden",
              backend ->
                  builder()
                      .key(LOCAL)
                      .key(S1)
                      .key(S2)
                      .sealKeys("a")
                      .forbidKid("s1-kid")
                      .forbidKid("s2-kid")
                      .keyWrapper(backend)
                      .build()),
          named(
              "the alg is forbidden",
              backend ->
                  builder()
                      .key(LOCAL)
                      .key(S1)
                      .key(S2)
                      .sealKeys("a")
                      .forbidAlg(ScriptedKeyWrapper.ALG)
                      .keyWrapper(backend)
                      .build()),
          named("the slots' keys are not configured here", _ -> builder().key(LOCAL).build()));
    }

    @ParameterizedTest
    @MethodSource("openersWithoutAUsableSlot")
    void no_usable_slot_fails_before_any_backend_call(Function<ScriptedKeyWrapper, Bulla> opener) {
      byte[] envelope = sealTwoScripted();
      var backend = new ScriptedKeyWrapper();
      var bulla = opener.apply(backend);

      assertOpenFails(bulla, envelope, CTX);
      assertThat(backend.recoveries()).isEmpty();
    }

    @Test
    void recovering_never_creates_a_new_kwk() {
      byte[] envelope = sealTwoScripted();
      var backend = new ScriptedKeyWrapper().script("s1", RECOVER);

      Ops.open(scriptedOpener(backend), Envelope.fromBytes(envelope), CTX);

      assertThat(backend.newKwkCalls()).isZero();
    }
  }
}
