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
package org.jwcarman.bulla.internal.engine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.ServiceConfigurationError;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.LocalKeyHolder;
import org.jwcarman.bulla.spi.PrivateKeyHolder;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class PrivateKeyHoldersTest {

  private static final String REF = "local:k";

  private final LocalKeyHolder first = new LocalKeyHolder();
  private final LocalKeyHolder second = new LocalKeyHolder();

  private static Supplier<Iterable<PrivateKeyHolder>> discovering(PrivateKeyHolder... found) {
    return () -> List.of(found);
  }

  @Test
  void an_explicit_holder_is_used_without_discovery() {
    var holders =
        PrivateKeyHolders.of(
            List.of(first),
            () -> {
              throw new AssertionError("discovery must not run");
            });

    assertThat(holders.holder(REF)).isSameAs(first);
  }

  @Test
  void an_explicit_holder_wins_over_a_discovered_one() {
    var holders = PrivateKeyHolders.of(List.of(first), discovering(second));

    assertThat(holders.holder(REF)).isSameAs(first);
  }

  @Test
  void a_discovered_holder_serves_a_reference_no_explicit_one_holds() {
    var holders = PrivateKeyHolders.of(List.of(), discovering(first));

    assertThat(holders.holder(REF)).isSameAs(first);
  }

  @Test
  void discovery_runs_once() {
    var loads = new AtomicInteger();
    var holders =
        PrivateKeyHolders.of(
            List.of(),
            () -> {
              loads.incrementAndGet();
              return List.of(first);
            });

    holders.holder(REF);
    holders.holder(REF);

    assertThat(loads).hasValue(1);
  }

  @Test
  void a_reference_no_holder_holds_is_refused_without_its_value() {
    var holders = PrivateKeyHolders.of(List.of(first), discovering(second));

    assertThatThrownBy(() -> holders.holder("secret-arn"))
        .isInstanceOf(BullaConfigurationException.class)
        .hasMessageContaining("private-key-ref is not held by any private key holder")
        .hasMessageContaining("never an alias")
        .hasMessageNotContaining("secret-arn");
  }

  @Test
  void two_explicit_holders_of_one_reference_are_refused() {
    var holders = PrivateKeyHolders.of(List.of(first, second), discovering());

    assertThatThrownBy(() -> holders.holder(REF))
        .isInstanceOf(BullaConfigurationException.class)
        .hasMessageContaining("more than one registered private key holder; register only one");
  }

  @Test
  void two_discovered_holders_of_one_reference_are_refused() {
    var holders = PrivateKeyHolders.of(List.of(), discovering(first, second));

    assertThatThrownBy(() -> holders.holder(REF))
        .isInstanceOf(BullaConfigurationException.class)
        .hasMessageContaining("register one with privateKeyHolder(...)");
  }

  @Test
  void a_holder_that_cannot_be_loaded_is_a_configuration_error() {
    var holders =
        PrivateKeyHolders.of(
            List.of(),
            () -> {
              throw new ServiceConfigurationError("broken jar");
            });

    assertThatThrownBy(() -> holders.holder(REF))
        .isInstanceOf(BullaConfigurationException.class)
        .hasMessage("a private key holder could not be loaded");
  }

  @Test
  void none_holds_nothing() {
    var holders = PrivateKeyHolders.none();

    assertThatThrownBy(() -> holders.holder(REF)).isInstanceOf(BullaConfigurationException.class);
  }

  @Test
  void load_discovers_with_the_service_loader_and_core_registers_no_holder() {
    var holders = PrivateKeyHolders.load(List.of());

    assertThatThrownBy(() -> holders.holder(REF)).isInstanceOf(BullaConfigurationException.class);
  }
}
