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
package org.jwcarman.bulla.autoconfigure;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.refresh.StaleListener;
import org.jwcarman.bulla.refresh.StaleRead;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.micrometer.metrics.autoconfigure.CompositeMeterRegistryAutoConfiguration;
import org.springframework.boot.micrometer.metrics.autoconfigure.MetricsAutoConfiguration;
import org.springframework.boot.micrometer.metrics.autoconfigure.export.simple.SimpleMetricsExportAutoConfiguration;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.assertj.AssertableApplicationContext;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

/** How the starter reports stale reads: an application listener, else Micrometer, else logs. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class StaleReportingTest {

  private static final Context CTX = Context.of("table", "patients", "id", "42");
  private static final byte[] RECORD = "a record".getBytes(UTF_8);
  private static final String LOCAL = "LOCAL-HKDF-SHA256";
  private static final String OLD_SECRET = TestKeys.localSecret();
  private static final String METER = "bulla.stale.reads";

  private final ApplicationContextRunner runner =
      new ApplicationContextRunner()
          .withConfiguration(AutoConfigurations.of(BullaAutoConfiguration.class))
          // Never the real environment: the OpenBao client reads an empty one.
          .withBean(OpenBaoAutoConfiguration.class, () -> new OpenBaoAutoConfiguration(Map.of()));

  /** Seals with {@code old}, opens with {@code old} and {@code main}: stale with SLOT_SET. */
  private static final String[] MOVED_TO_MAIN = {
    "bulla.keys.old.alg=" + LOCAL,
    "bulla.keys.old.kid=old-kid",
    "bulla.keys.old.secret=" + OLD_SECRET,
    "bulla.keys.main.alg=" + LOCAL,
    "bulla.keys.main.kid=main-kid",
    "bulla.keys.main.secret=" + TestKeys.localSecret(),
    "bulla.seal.keys=main"
  };

  private static final String[] OPEN_ONLY = {
    "bulla.open-only=true",
    "bulla.keys.old.alg=" + LOCAL,
    "bulla.keys.old.kid=old-kid",
    "bulla.keys.old.secret=" + OLD_SECRET
  };

  /** An envelope sealed with only the {@code old} key. */
  private static Envelope sealedWithOld() {
    var writer = Bulla.builder().key(TestConfigs.local("old", OLD_SECRET)).build();
    return writer.sealer(Kind.raw()).seal(CTX, RECORD);
  }

  private static Staleness openOld(AssertableApplicationContext context) {
    var opened = context.getBean(Bulla.class).opener(Kind.raw()).open(CTX, sealedWithOld());
    assertThat(opened.value()).isEqualTo(RECORD);
    return opened.staleness();
  }

  private static String staleReads(AssertableApplicationContext context) {
    return context.getBean(Bulla.class).summary().header().staleReads();
  }

  /** Remembers every stale read. */
  static final class RecordingListener implements StaleListener {

    final List<StaleRead> reads = new ArrayList<>();

    @Override
    public void staleRead(StaleRead read) {
      reads.add(read);
    }
  }

  @Nested
  class Without_a_stale_listener_bean {

    @Test
    void and_without_a_meter_registry_stale_reads_are_logged() {
      runner
          .withPropertyValues(MOVED_TO_MAIN)
          .run(context -> {
            assertThat(context).hasNotFailed().doesNotHaveBean(StaleListener.class);
            assertThat(staleReads(context)).isEqualTo("logged");
            assertThat(openOld(context))
                .isEqualTo(new Staleness.Stale(EnumSet.of(Reason.SLOT_SET)));
          });
    }

    @Test
    void and_without_micrometer_on_the_classpath_stale_reads_are_logged() {
      runner
          .withClassLoader(new FilteredClassLoader(MeterRegistry.class))
          .withPropertyValues(MOVED_TO_MAIN)
          .run(context -> {
            assertThat(context).hasNotFailed().doesNotHaveBean(StaleListener.class);
            assertThat(staleReads(context)).isEqualTo("logged");
          });
    }

    @Test
    void and_with_a_meter_registry_stale_reads_are_counted() {
      runner
          .withBean(MeterRegistry.class, SimpleMeterRegistry::new)
          .withPropertyValues(MOVED_TO_MAIN)
          .run(context -> {
            assertThat(context).hasSingleBean(MicrometerStaleListener.class);
            assertThat(staleReads(context))
                .isEqualTo("reported to " + MicrometerStaleListener.class.getName());

            openOld(context);
            openOld(context);

            var counter =
                context
                    .getBean(MeterRegistry.class)
                    .get(METER)
                    .tag("purpose", "raw")
                    .tag("reason", "slot_set")
                    .counter();
            assertThat(counter.count()).isEqualTo(2);
          });
    }

    @Test
    void the_counter_follows_spring_boots_own_meter_registry() {
      runner
          .withConfiguration(
              AutoConfigurations.of(
                  MetricsAutoConfiguration.class,
                  SimpleMetricsExportAutoConfiguration.class,
                  CompositeMeterRegistryAutoConfiguration.class))
          .withPropertyValues(MOVED_TO_MAIN)
          .run(context -> {
            assertThat(context).hasSingleBean(MicrometerStaleListener.class);

            openOld(context);

            assertThat(context.getBean(MeterRegistry.class).get(METER).counter().count())
                .isEqualTo(1);
          });
    }

    @Test
    void an_open_only_service_with_micrometer_starts_and_measures_nothing() {
      runner
          .withBean(MeterRegistry.class, SimpleMeterRegistry::new)
          .withPropertyValues(OPEN_ONLY)
          .run(context -> {
            assertThat(context).hasNotFailed().hasSingleBean(MicrometerStaleListener.class);
            assertThat(staleReads(context)).isEqualTo("not measured (open-only)");

            assertThat(openOld(context)).isEqualTo(new Staleness.Unmeasured());
            assertThat(context.getBean(MeterRegistry.class).find(METER).counters()).isEmpty();
          });
    }
  }

  @Nested
  class With_a_stale_listener_bean {

    @Test
    void the_application_listener_hears_stale_reads() {
      runner
          .withBean(RecordingListener.class, RecordingListener::new)
          .withPropertyValues(MOVED_TO_MAIN)
          .run(context -> {
            assertThat(staleReads(context))
                .isEqualTo("reported to " + RecordingListener.class.getName());

            openOld(context);

            assertThat(context.getBean(RecordingListener.class).reads)
                .singleElement()
                .satisfies(read -> {
                  assertThat(read.purpose()).isEqualTo("raw");
                  assertThat(read.stale().reasons()).containsExactly(Reason.SLOT_SET);
                });
          });
    }

    @Test
    void the_application_listener_wins_over_micrometer() {
      runner
          .withBean(MeterRegistry.class, SimpleMeterRegistry::new)
          .withBean(RecordingListener.class, RecordingListener::new)
          .withPropertyValues(MOVED_TO_MAIN)
          .run(context -> {
            assertThat(context)
                .hasSingleBean(StaleListener.class)
                .doesNotHaveBean(MicrometerStaleListener.class);

            openOld(context);

            assertThat(context.getBean(RecordingListener.class).reads).hasSize(1);
            assertThat(context.getBean(MeterRegistry.class).find(METER).counters()).isEmpty();
          });
    }

    @Test
    void ignoring_turns_reporting_off() {
      runner
          .withBean(MeterRegistry.class, SimpleMeterRegistry::new)
          .withBean(StaleListener.class, StaleListener::ignore)
          .withPropertyValues(MOVED_TO_MAIN)
          .run(context -> {
            assertThat(staleReads(context)).isEqualTo("ignored");

            openOld(context);

            assertThat(context.getBean(MeterRegistry.class).find(METER).counters()).isEmpty();
          });
    }

    @Test
    void an_open_only_service_accepts_it_and_never_calls_it() {
      runner
          .withBean(RecordingListener.class, RecordingListener::new)
          .withPropertyValues(OPEN_ONLY)
          .run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(staleReads(context)).isEqualTo("not measured (open-only)");

            openOld(context);

            assertThat(context.getBean(RecordingListener.class).reads).isEmpty();
          });
    }
  }
}
