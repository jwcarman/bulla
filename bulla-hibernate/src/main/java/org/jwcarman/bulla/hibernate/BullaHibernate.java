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
package org.jwcarman.bulla.hibernate;

import org.hibernate.integrator.spi.Integrator;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.hibernate.internal.BullaIntegrator;
import org.jwcarman.bulla.hibernate.internal.SealingRegistry;

/**
 * Sealed entity fields for one {@link Bulla}. Install its {@link #integrator()} in Hibernate (the
 * Spring Boot starter does it for you) and every {@link Sealed} field is sealed on write and opened
 * on load.
 *
 * <pre>{@code
 * BullaHibernate sealed = BullaHibernate.create(bulla);
 * var registry = new BootstrapServiceRegistryBuilder().applyIntegrator(sealed.integrator()).build();
 * }</pre>
 */
public final class BullaHibernate {

  private final SealingRegistry registry;

  private BullaHibernate(Bulla bulla) {
    this.registry = new SealingRegistry(bulla);
  }

  /**
   * Sealed entity fields sealed and opened by a Bulla. Use one per Bulla: it keeps one kind per
   * purpose, and Bulla refuses two different kinds with the same purpose.
   *
   * @param bulla the Bulla
   * @return the module's entry point
   */
  public static BullaHibernate create(Bulla bulla) {
    return new BullaHibernate(bulla);
  }

  /**
   * The Hibernate integrator that installs the sealing listeners.
   *
   * @return the integrator
   */
  public Integrator integrator() {
    return new BullaIntegrator(registry);
  }
}
