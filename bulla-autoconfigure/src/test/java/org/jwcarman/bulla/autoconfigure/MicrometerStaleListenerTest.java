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

import static org.assertj.core.api.Assertions.assertThat;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.util.EnumSet;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.StaleRead;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.Staleness.Reason;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class MicrometerStaleListenerTest {

  private final SimpleMeterRegistry registry = new SimpleMeterRegistry();
  private final MicrometerStaleListener listener = new MicrometerStaleListener(registry);

  private static StaleRead read(String purpose, Reason first, Reason... rest) {
    return new StaleRead(
        purpose, new Staleness.Stale(EnumSet.of(first, rest)), new Provenance.Unsigned());
  }

  private double count(String purpose, String reason) {
    var counter =
        registry
            .find(MicrometerStaleListener.METER)
            .tag("purpose", purpose)
            .tag("reason", reason)
            .counter();
    return counter == null ? 0 : counter.count();
  }

  @Nested
  class A_stale_read {

    @Test
    void counts_once_for_each_of_its_reasons() {
      listener.staleRead(read("patient-record", Reason.SLOT_SET, Reason.SIGNER));

      assertThat(count("patient-record", "slot_set")).isEqualTo(1);
      assertThat(count("patient-record", "signer")).isEqualTo(1);
      assertThat(registry.find(MicrometerStaleListener.METER).counters()).hasSize(2);
    }

    @Test
    void is_counted_under_bulla_stale_reads() {
      listener.staleRead(read("raw", Reason.CIPHER));

      assertThat(MicrometerStaleListener.METER).isEqualTo("bulla.stale.reads");
      assertThat(count("raw", "cipher")).isEqualTo(1);
    }

    @Test
    void tags_every_reason_in_lower_case() {
      listener.staleRead(read("raw", Reason.DECRYPT_ONLY_KEY, Reason.CONTEXT));

      assertThat(count("raw", "decrypt_only_key")).isEqualTo(1);
      assertThat(count("raw", "context")).isEqualTo(1);
    }
  }

  @Nested
  class Several_stale_reads {

    @Test
    void accumulate_per_purpose_and_reason() {
      listener.staleRead(read("patient-record", Reason.SLOT_SET));
      listener.staleRead(read("patient-record", Reason.SLOT_SET, Reason.CIPHER));
      listener.staleRead(read("invoice", Reason.SLOT_SET));

      assertThat(count("patient-record", "slot_set")).isEqualTo(2);
      assertThat(count("patient-record", "cipher")).isEqualTo(1);
      assertThat(count("invoice", "slot_set")).isEqualTo(1);
    }
  }
}
