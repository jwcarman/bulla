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

import org.jwcarman.bulla.Bulla;
import org.springframework.boot.actuate.autoconfigure.endpoint.condition.ConditionalOnAvailableEndpoint;
import org.springframework.boot.actuate.autoconfigure.endpoint.expose.EndpointExposure;
import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnSingleCandidate;
import org.springframework.context.annotation.Bean;

/**
 * Contributes the read-only {@code bulla} actuator endpoint when Actuator is on the classpath and
 * the endpoint is available: its access is {@code none} unless {@code
 * management.endpoint.bulla.access} raises it, and it must be exposed, for example through {@code
 * management.endpoints.web.exposure.include}. It describes the application's one {@link Bulla} (or
 * its primary one) and backs off when there are several. An application without Actuator is
 * unaffected.
 */
@AutoConfiguration(after = BullaAutoConfiguration.class)
@ConditionalOnClass({Endpoint.class, ConditionalOnAvailableEndpoint.class})
public class BullaEndpointAutoConfiguration {

  /** Created by Spring Boot when the auto-configuration applies. */
  public BullaEndpointAutoConfiguration() {
    // Nothing to set up: the beans are built on demand.
  }

  /**
   * The {@code bulla} endpoint.
   *
   * @param bulla the application's instance
   * @return the endpoint
   */
  @Bean
  @ConditionalOnMissingBean
  @ConditionalOnSingleCandidate(Bulla.class)
  @ConditionalOnAvailableEndpoint
  public BullaEndpoint bullaEndpoint(Bulla bulla) {
    return new BullaEndpoint(bulla);
  }

  /**
   * The {@code cbom} selector of the {@code bulla} endpoint, on the web only.
   *
   * @param bulla the application's instance
   * @param properties the {@code bulla.*} properties
   * @return the web extension
   */
  @Bean
  @ConditionalOnMissingBean
  @ConditionalOnBean(BullaEndpoint.class)
  @ConditionalOnAvailableEndpoint(exposure = EndpointExposure.WEB)
  public BullaEndpointWebExtension bullaEndpointWebExtension(
      Bulla bulla, BullaProperties properties) {
    return new BullaEndpointWebExtension(bulla, properties.cbom().includeKeyRefs());
  }
}
