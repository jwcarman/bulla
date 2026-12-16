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
package org.jwcarman.bulla.hibernate.internal;

import org.hibernate.boot.Metadata;
import org.hibernate.boot.spi.BootstrapContext;
import org.hibernate.engine.jdbc.connections.spi.MultiTenantConnectionProvider;
import org.hibernate.engine.spi.SessionFactoryImplementor;
import org.hibernate.event.service.spi.EventListenerRegistry;
import org.hibernate.event.spi.EventType;
import org.hibernate.integrator.spi.Integrator;

/** Reads the sealed fields from Hibernate's mapping and installs the sealing listener. */
public final class BullaIntegrator implements Integrator {

  private final SealingRegistry registry;

  /**
   * Creates an integrator that fills a registry.
   *
   * @param registry the registry
   */
  public BullaIntegrator(SealingRegistry registry) {
    this.registry = registry;
  }

  @Override
  public void integrate(
      Metadata metadata,
      BootstrapContext bootstrapContext,
      SessionFactoryImplementor sessionFactory) {
    var services = sessionFactory.getServiceRegistry();
    registry.read(
        metadata,
        sessionFactory.getProperties(),
        services.getService(MultiTenantConnectionProvider.class) != null);
    var listener = new SealingListener(registry);
    var listeners = services.requireService(EventListenerRegistry.class);
    listeners.appendListeners(EventType.PRE_INSERT, listener);
    listeners.appendListeners(EventType.PRE_UPDATE, listener);
    listeners.appendListeners(EventType.POST_INSERT, listener);
    listeners.appendListeners(EventType.POST_UPDATE, listener);
    listeners.appendListeners(EventType.POST_LOAD, listener);
  }
}
