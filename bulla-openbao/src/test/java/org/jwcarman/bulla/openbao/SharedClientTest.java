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
package org.jwcarman.bulla.openbao;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.openbao.client.OpenBaoClient;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SharedClientTest {

  @Test
  void the_client_is_made_on_first_use_and_then_kept() {
    var made = new AtomicInteger();
    var shared =
        new SharedClient(() -> {
          made.incrementAndGet();
          return OpenBaoClient.builder().build();
        });
    var before = made.get();
    var first = shared.get();

    assertThat(before).isZero();
    assertThat(shared.get()).isSameAs(first);
    assertThat(made).hasValue(1);
  }

  @Test
  void a_failure_keeps_nothing_so_the_next_use_tries_again() {
    var attempts = new AtomicInteger();
    var shared =
        new SharedClient(() -> {
          if (attempts.incrementAndGet() == 1) {
            throw new IllegalArgumentException("address must be an https URL");
          }
          return OpenBaoClient.builder().build();
        });

    assertThatThrownBy(shared::get)
        .isExactlyInstanceOf(BullaConfigurationException.class)
        .hasMessage(
            "the OpenBao client from the environment (BAO_ADDR, BAO_TOKEN, BAO_NAMESPACE,"
                + " BAO_CACERT): address must be an https URL");
    assertThat(shared.get()).isNotNull();
  }

  @Test
  void a_given_client_is_used_as_is() {
    var client = OpenBaoClient.builder().build();

    assertThat(SharedClient.of(client).get()).isSameAs(client);
  }
}
