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

import java.util.ArrayList;
import java.util.List;
import org.hibernate.integrator.spi.Integrator;
import org.hibernate.jpa.boot.spi.IntegratorProvider;
import org.hibernate.jpa.boot.spi.JpaSettings;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.hibernate.BullaHibernate;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnSingleCandidate;
import org.springframework.boot.hibernate.autoconfigure.HibernatePropertiesCustomizer;
import org.springframework.context.annotation.Bean;

/**
 * Sealed Hibernate entity fields: installs bulla-hibernate in Spring Boot's Hibernate {@code
 * EntityManagerFactory}, so every {@code @Sealed} field is sealed on write and opened on load.
 */
@AutoConfiguration(after = BullaAutoConfiguration.class)
@ConditionalOnClass({BullaHibernate.class, HibernatePropertiesCustomizer.class})
public class BullaHibernateAutoConfiguration {

  /** Created by Spring Boot when the auto-configuration applies. */
  public BullaHibernateAutoConfiguration() {
    // Nothing to set up: the beans are built on demand.
  }

  /**
   * Sealed entity fields for the application's Bulla.
   *
   * @param bulla the application's instance
   * @return the module's entry point
   */
  @Bean
  @ConditionalOnMissingBean
  @ConditionalOnSingleCandidate(Bulla.class)
  public BullaHibernate bullaHibernate(Bulla bulla) {
    return BullaHibernate.create(bulla);
  }

  /**
   * Adds bulla-hibernate's integrator to Hibernate's, keeping any integrator provider the
   * application set.
   *
   * @param bullaHibernate the module's entry point
   * @return the customizer
   */
  @Bean
  @ConditionalOnBean(BullaHibernate.class)
  public HibernatePropertiesCustomizer bullaHibernatePropertiesCustomizer(
      BullaHibernate bullaHibernate) {
    return properties -> {
      var integrators = new ArrayList<Integrator>();
      if (properties.get(JpaSettings.INTEGRATOR_PROVIDER) instanceof IntegratorProvider existing) {
        integrators.addAll(existing.getIntegrators());
      }
      integrators.add(bullaHibernate.integrator());
      List<Integrator> all = List.copyOf(integrators);
      properties.put(JpaSettings.INTEGRATOR_PROVIDER, (IntegratorProvider) () -> all);
    };
  }
}
