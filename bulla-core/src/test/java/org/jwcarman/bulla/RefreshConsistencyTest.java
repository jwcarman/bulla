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
import static org.jwcarman.bulla.EngineFixtures.CTX;
import static org.jwcarman.bulla.EngineFixtures.DSA_65_OTHER;
import static org.jwcarman.bulla.EngineFixtures.FRAME_SIZE;
import static org.jwcarman.bulla.EngineFixtures.KEM_768;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.kem;
import static org.jwcarman.bulla.EngineFixtures.kemWriterOnly;
import static org.jwcarman.bulla.EngineFixtures.plaintext;
import static org.jwcarman.bulla.EngineFixtures.writer;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.List;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.error.RejectedWriterException;
import org.jwcarman.bulla.refresh.Obstacle;
import org.jwcarman.bulla.refresh.RefreshOutcome;
import org.jwcarman.bulla.refresh.Remaining;

/**
 * The in-memory {@code refresh}, the streamed {@code refresh} and {@code refreshBody} give the same
 * answer for the same value: the same arm, the same obstacles, the same exception. The one
 * sanctioned difference is a rewrap that must verify the body first, which only the in-memory
 * refresh makes.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class RefreshConsistencyTest {

  private static final byte[] PLAINTEXT = plaintext(2 * FRAME_SIZE + 7);
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig B = ConfigFixtures.local("b");

  /** What a refresh answered: its arm and obstacles, or the exception it threw. */
  private record Answer(String arm, List<Remaining> remaining, Class<?> thrown) {

    static Answer of(RefreshOutcome<?> outcome) {
      return switch (outcome) {
        case RefreshOutcome.Current<?> _ -> new Answer("Current", List.of(), null);
        case RefreshOutcome.Replaced<?>(var _, var remaining) ->
            new Answer("Replaced", remaining, null);
        case RefreshOutcome.Blocked<?>(var remaining) -> new Answer("Blocked", remaining, null);
      };
    }

    static Answer thrown(RuntimeException e) {
      return new Answer(null, List.of(), e.getClass());
    }
  }

  /** The three answers for one value. */
  private record Answers(Answer inMemory, Answer streamed, Answer body) {}

  private static Answers refreshEveryWay(Refresher<Context> refresher, Envelope envelope) {
    return new Answers(
        inMemory(refresher, envelope), streamed(refresher, envelope), body(refresher, envelope));
  }

  private static Answer inMemory(Refresher<Context> refresher, Envelope envelope) {
    try {
      return Answer.of(refresher.refresh(CTX, envelope));
    } catch (RefusedException | RejectedWriterException e) {
      return Answer.thrown(e);
    }
  }

  private static Answer streamed(Refresher<Context> refresher, Envelope envelope) {
    try {
      return Answer.of(
          refresher.refresh(
              CTX, new ByteArrayInputStream(envelope.bytes()), new ByteArrayOutputStream()));
    } catch (RefusedException | RejectedWriterException e) {
      return Answer.thrown(e);
    } catch (IOException e) {
      throw new AssertionError(e);
    }
  }

  private static Answer body(Refresher<Context> refresher, Envelope envelope) {
    try {
      return Answer.of(
          refresher.refreshBody(
              CTX,
              envelope.header(),
              new ByteArrayInputStream(envelope.body().bytes()),
              new ByteArrayOutputStream()));
    } catch (RefusedException | RejectedWriterException e) {
      return Answer.thrown(e);
    } catch (IOException e) {
      throw new AssertionError(e);
    }
  }

  private static void assertAllAgree(Answers answers, Answer expected) {
    assertThat(answers.inMemory()).isEqualTo(expected);
    assertThat(answers.streamed()).isEqualTo(expected);
    assertThat(answers.body()).isEqualTo(expected);
  }

  @Nested
  class Every_size_agrees {

    @Test
    void on_a_current_value() {
      Bulla bulla = builder().key(A).build();
      Envelope envelope = Ops.seal(bulla, PLAINTEXT, CTX);

      assertAllAgree(
          refreshEveryWay(bulla.refresher(Kind.raw()), envelope),
          new Answer("Current", List.of(), null));
    }

    @Test
    void on_a_stale_value_that_needs_only_a_rewrap() {
      Envelope envelope = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX);
      Bulla rotated = builder().key(A).key(B).sealKeys("b").build();

      assertAllAgree(
          refreshEveryWay(rotated.refresher(Kind.raw()), envelope),
          new Answer("Replaced", List.of(), null));
    }

    @Test
    void on_a_writer_the_kind_does_not_accept() {
      Envelope unsigned = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX);
      Bulla bulla = builder().key(A).key(B).sealKeys("b").signer(writer()).build();

      assertAllAgree(
          refreshEveryWay(bulla.refresher(Kind.raw().writtenBy("writer")), unsigned),
          new Answer(null, List.of(), RejectedWriterException.class));
    }
  }

  @Nested
  class When_the_body_must_be_verified_first {

    private final KeyConfig intake = kem("intake", "ML-KEM-768-SHA256", KEM_768);
    private final Bulla service =
        builder().key(A).key(intake).sealKeys("a").signer(writer()).build();

    private Envelope sealedBy(Identity signer) {
      return Ops.seal(
          builder()
              .key(kemWriterOnly("intake", "ML-KEM-768-SHA256", KEM_768))
              .signer(signer)
              .sealSigner("writer")
              .build(),
          PLAINTEXT,
          CTX);
    }

    @Test
    void only_the_in_memory_refresh_makes_the_rewrap() {
      Answers answers = refreshEveryWay(service.refresher(Kind.raw()), sealedBy(writer()));

      var leftToMemory =
          new Answer(
              "Blocked",
              List.of(new Remaining(Reason.SLOT_SET, new Obstacle.NeedsInMemoryRefresh())),
              null);
      assertThat(answers.inMemory()).isEqualTo(new Answer("Replaced", List.of(), null));
      assertThat(answers.streamed()).isEqualTo(leftToMemory);
      assertThat(answers.body()).isEqualTo(leftToMemory);
    }

    @Test
    void a_forged_signature_is_refused_by_every_size() {
      var impostor = ConfigFixtures.signer("writer", "writer-sid", "ML-DSA-65", DSA_65_OTHER);

      assertAllAgree(
          refreshEveryWay(service.refresher(Kind.raw()), sealedBy(impostor)),
          new Answer(null, List.of(), RefusedException.class));
    }
  }
}
