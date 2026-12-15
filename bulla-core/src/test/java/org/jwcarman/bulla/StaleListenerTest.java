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

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.withState;

import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Level;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.config.ValueCodec;
import org.jwcarman.bulla.error.CodecException;
import org.jwcarman.bulla.refresh.Obstacle;
import org.jwcarman.bulla.refresh.RefreshLeftover;
import org.jwcarman.bulla.refresh.RefreshOutcome;
import org.jwcarman.bulla.refresh.Remaining;
import org.jwcarman.bulla.refresh.StaleListener;
import org.jwcarman.bulla.refresh.StaleRead;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class StaleListenerTest {

  record Account(UUID id) {}

  private static final String STALE_LOGGER = "org.jwcarman.bulla.stale";
  private static final String SECRET = "s3cr3t-token-value";
  private static final UUID ID = UUID.fromString("0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0");
  private static final Account ACCOUNT = new Account(ID);
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig B = ConfigFixtures.local("b");
  private static final KeyConfig X = ConfigFixtures.local("x");
  private static final Context RAW_CTX = Context.of("table", "accounts", "id", "42");
  private static final Staleness.Stale SLOT_SET = new Staleness.Stale(Set.of(Reason.SLOT_SET));

  /** Seals with key {@code a} alone; one per test, since each test builds its own kind. */
  private final Bulla sealing = builder().key(A).build();

  private final List<String> events = new CopyOnWriteArrayList<>();
  private final List<StaleRead> reads = new CopyOnWriteArrayList<>();

  private final ValueCodec<String> codec =
      ValueCodec.of(
          value -> value.getBytes(UTF_8),
          bytes -> {
            events.add("decode");
            return new String(bytes, UTF_8);
          });
  private final Kind<Account, String> token =
      Kind.of("api-token", Account.class, codec).contextUuid("id", Account::id);

  /** Seals with key {@code b}, so values with only a slot for {@code a} are stale. */
  private static BullaBuilder rotated() {
    return builder().key(A).key(B).sealKeys("b");
  }

  private void recordRead(StaleRead read) {
    events.add("stale");
    reads.add(read);
  }

  private Envelope stale() {
    return sealing.sealer(token).seal(ACCOUNT, SECRET);
  }

  @Nested
  class A_listener {

    @Test
    void is_called_once_per_stale_open_after_decoding() {
      var bulla = rotated().staleListener(StaleListenerTest.this::recordRead).build();
      var opener = bulla.opener(token);

      assertThat(opener.open(ACCOUNT, stale()).value()).isEqualTo(SECRET);
      assertThat(opener.open(ACCOUNT, stale()).value()).isEqualTo(SECRET);

      assertThat(events).containsExactly("decode", "stale", "decode", "stale");
      assertThat(reads)
          .containsOnly(new StaleRead("api-token", SLOT_SET, new Provenance.Unsigned()))
          .hasSize(2);
    }

    @Test
    void is_not_called_when_the_codec_fails_on_a_stale_value() {
      ValueCodec<String> failing =
          ValueCodec.of(
              value -> value.getBytes(UTF_8),
              bytes -> {
                throw new IllegalStateException("schema changed");
              });
      Kind<Account, String> broken =
          Kind.of("api-token", Account.class, failing).contextUuid("id", Account::id);
      var opener = rotated().staleListener(reads::add).build().opener(broken);
      var envelope = stale();

      assertThatThrownBy(() -> opener.open(ACCOUNT, envelope))
          .isExactlyInstanceOf(CodecException.class);
      assertThat(reads).isEmpty();
    }

    @Test
    void is_not_called_for_a_current_value() {
      var bulla = rotated().staleListener(reads::add).build();
      var envelope = bulla.sealer(token).seal(ACCOUNT, SECRET);

      bulla.opener(token).open(ACCOUNT, envelope).value();

      assertThat(reads).isEmpty();
    }

    @Test
    void names_a_raw_kind_raw() {
      var bulla = rotated().staleListener(reads::add).build();
      var envelope = sealing.sealer(Kind.raw()).seal(RAW_CTX, new byte[] {1});

      bulla.opener(Kind.raw()).open(RAW_CTX, envelope).value();

      assertThat(reads).containsExactly(new StaleRead("raw", SLOT_SET, new Provenance.Unsigned()));
    }

    @Test
    void that_throws_is_logged_naming_the_purpose_and_the_open_succeeds() {
      var bulla =
          rotated()
              .staleListener(_ -> {
                throw new IllegalStateException("listener broke on " + SECRET);
              })
              .build();

      try (var log = LogCapture.of(STALE_LOGGER)) {
        assertThat(bulla.opener(token).open(ACCOUNT, stale()).value()).isEqualTo(SECRET);

        assertThat(log.records())
            .singleElement()
            .satisfies(logRecord -> {
              assertThat(logRecord.getLevel()).isEqualTo(Level.WARNING);
              assertThat(logRecord.getMessage()).contains("'api-token'").doesNotContain(SECRET);
              assertThat(logRecord.getThrown()).isNull();
            });
      }
    }

    @Test
    void is_never_called_on_an_open_only_bulla() {
      var bulla = builder().key(A).openOnly().staleListener(reads::add).build();

      Opened<String> opened = bulla.opener(token).open(ACCOUNT, stale());

      assertThat(opened.staleness()).isEqualTo(new Staleness.Unmeasured());
      assertThat(reads).isEmpty();
    }
  }

  @Nested
  class By_default {

    @Test
    void the_first_stale_read_is_logged_with_its_purpose_and_reasons() {
      var bulla = rotated().build();

      try (var log = LogCapture.of(STALE_LOGGER)) {
        bulla.opener(token).open(ACCOUNT, stale()).value();

        assertThat(log.messages(Level.WARNING))
            .singleElement()
            .asString()
            .contains("'api-token'")
            .contains("SLOT_SET=1")
            .doesNotContain(SECRET)
            .doesNotContain(ID.toString());
      }
    }

    @Test
    void stale_reads_within_a_minute_of_the_last_line_are_only_counted() {
      var bulla = rotated().build();
      var opener = bulla.opener(token);

      try (var log = LogCapture.of(STALE_LOGGER)) {
        opener.open(ACCOUNT, stale());
        opener.open(ACCOUNT, stale());
        opener.open(ACCOUNT, stale());

        assertThat(log.messages(Level.WARNING)).hasSize(1);
      }
    }

    @Test
    void ignore_turns_reporting_off() {
      var bulla = rotated().staleListener(StaleListener.ignore()).build();

      try (var log = LogCapture.of(STALE_LOGGER)) {
        assertThat(bulla.opener(token).open(ACCOUNT, stale()).value()).isEqualTo(SECRET);

        assertThat(log.records()).isEmpty();
      }
    }

    @Test
    void ignore_is_one_shared_instance() {
      assertThat(StaleListener.ignore()).isSameAs(StaleListener.ignore());
    }
  }

  @Nested
  class Refresh_leftovers {

    private final List<RefreshLeftover> heard = new CopyOnWriteArrayList<>();

    private final StaleListener listener =
        new StaleListener() {
          @Override
          public void staleRead(StaleRead read) {
            reads.add(read);
          }

          @Override
          public void refreshLeftover(RefreshLeftover leftover) {
            heard.add(leftover);
          }
        };

    private final Remaining cipherForeign =
        new Remaining(Reason.CIPHER, new Obstacle.ForeignSlots());

    /** A value with a slot for key {@code x}, which no refresher here has, under ChaCha20. */
    private Envelope withForeignSlots() {
      return Ops.seal(
          builder().key(A).key(X).sealKeys("a", "x").sealCipher(Ciphers.CHACHA20_POLY1305).build(),
          new byte[] {1},
          RAW_CTX);
    }

    @Test
    void a_partial_refresh_reports_its_leftovers_to_the_listener() {
      var refresher =
          builder()
              .key(withState(A, KeyState.DECRYPT_ONLY))
              .key(B)
              .sealKeys("b")
              .staleListener(listener)
              .build()
              .refresher(Kind.raw());
      Envelope stored = withForeignSlots();

      var outcome = refresher.refresh(RAW_CTX, stored);

      assertThat(outcome).isInstanceOf(RefreshOutcome.Replaced.class);
      assertThat(heard)
          .singleElement()
          .satisfies(leftover -> {
            assertThat(leftover.purpose()).isEqualTo("raw");
            assertThat(leftover.remaining()).containsExactly(cipherForeign);
          });
      assertThat(reads).isEmpty();
    }

    @Test
    void a_blocked_refresh_reports_its_leftovers_to_the_listener() {
      var refresher = builder().key(A).staleListener(listener).build().refresher(Kind.raw());
      Envelope stored = withForeignSlots();

      var outcome = refresher.refresh(RAW_CTX, stored);

      assertThat(outcome).isEqualTo(new RefreshOutcome.Blocked<>(List.of(cipherForeign)));
      assertThat(heard).containsExactly(new RefreshLeftover("raw", List.of(cipherForeign)));
    }

    @Test
    void a_complete_replacement_reports_nothing() {
      var refresher = rotated().staleListener(listener).build().refresher(Kind.raw());
      Envelope stored = Ops.seal(sealing, new byte[] {1}, RAW_CTX);

      var outcome = refresher.refresh(RAW_CTX, stored);

      assertThat(outcome).isInstanceOf(RefreshOutcome.Replaced.class);
      assertThat(heard).isEmpty();
    }

    @Test
    void a_current_value_reports_nothing() {
      var bulla = rotated().staleListener(listener).build();
      var refresher = bulla.refresher(Kind.raw());
      Envelope stored = Ops.seal(bulla, new byte[] {1}, RAW_CTX);

      var outcome = refresher.refresh(RAW_CTX, stored);

      assertThat(outcome).isEqualTo(new RefreshOutcome.Current<>());
      assertThat(heard).isEmpty();
    }

    @Test
    void a_listener_that_throws_is_logged_without_its_message_and_the_outcome_is_returned() {
      var refresher =
          builder()
              .key(A)
              .staleListener(
                  new StaleListener() {
                    @Override
                    public void staleRead(StaleRead read) {
                      reads.add(read);
                    }

                    @Override
                    public void refreshLeftover(RefreshLeftover leftover) {
                      throw new IllegalStateException("listener broke on " + SECRET);
                    }
                  })
              .build()
              .refresher(Kind.raw());
      Envelope stored = withForeignSlots();

      try (var log = LogCapture.of(STALE_LOGGER)) {
        var outcome = refresher.refresh(RAW_CTX, stored);

        assertThat(outcome).isInstanceOf(RefreshOutcome.Blocked.class);
        assertThat(log.records())
            .singleElement()
            .satisfies(logRecord -> {
              assertThat(logRecord.getLevel()).isEqualTo(Level.WARNING);
              assertThat(logRecord.getMessage()).contains("'raw'").doesNotContain(SECRET);
              assertThat(logRecord.getThrown()).isNull();
            });
      }
    }

    @Test
    void an_existing_lambda_listener_still_compiles_and_hears_stale_reads() {
      StaleListener lambda = reads::add;

      lambda.refreshLeftover(new RefreshLeftover("raw", List.of(cipherForeign)));

      assertThat(reads).isEmpty();
    }

    @Test
    void are_logged_by_default_with_purpose_reason_and_obstacle_and_no_value() {
      var refresher = builder().key(A).build().refresher(Kind.raw());
      Envelope stored = withForeignSlots();

      try (var log = LogCapture.of(STALE_LOGGER)) {
        refresher.refresh(RAW_CTX, stored);

        assertThat(log.messages(Level.WARNING))
            .singleElement()
            .asString()
            .contains("'raw'")
            .contains("CIPHER/ForeignSlots=1")
            .doesNotContain("table")
            .doesNotContain("accounts");
      }
    }
  }

  @Nested
  class The_startup_summary {

    private String staleReads(Bulla bulla) {
      return bulla.summary().header().staleReads();
    }

    @Test
    void says_logged_by_default() {
      assertThat(staleReads(rotated().build())).isEqualTo("logged");
    }

    @Test
    void names_the_listener_class() {
      var listener = new Recorder();

      assertThat(staleReads(rotated().staleListener(listener).build()))
          .isEqualTo("reported to " + Recorder.class.getName());
    }

    @Test
    void says_ignored() {
      assertThat(staleReads(rotated().staleListener(StaleListener.ignore()).build()))
          .isEqualTo("ignored");
    }

    @Test
    void says_not_measured_on_an_open_only_bulla_even_with_a_listener() {
      var bulla = builder().key(A).openOnly().staleListener(new Recorder()).build();

      assertThat(staleReads(bulla)).isEqualTo("not measured (open-only)");
    }

    @Test
    void is_a_line_of_the_logged_summary() {
      assertThat(StartupSummary.text(rotated().build().summary()))
          .contains("\n  stale reads: logged");
    }
  }

  @Nested
  class A_stale_read {

    @Test
    void refuses_nulls() {
      var writer = new Provenance.Unsigned();

      assertThatNullPointerException().isThrownBy(() -> new StaleRead(null, SLOT_SET, writer));
    }
  }

  private static final class Recorder implements StaleListener {

    @Override
    public void staleRead(StaleRead read) {
      // Nothing to do: only its class is named.
    }
  }
}
