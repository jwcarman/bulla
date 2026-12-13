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

import org.jwcarman.bulla.openbao.OpenBaoTransitKeyWrapper;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/**
 * Contributes the {@code OPENBAO-TRANSIT-SHA256} key wrapper when {@code bulla-openbao} is on the
 * classpath.
 *
 * <p>The default wrapper uses the JDK {@code HttpClient} with the JDK's default trust store. To
 * trust a private CA, or for any other HTTP setup, define your own {@link OpenBaoTransitKeyWrapper}
 * bean with {@code new OpenBaoTransitKeyWrapper(HttpTransport.of(client), Clock.systemUTC())}: it
 * replaces this one.
 */
@AutoConfiguration(before = BullaAutoConfiguration.class)
@ConditionalOnClass(OpenBaoTransitKeyWrapper.class)
public class OpenBaoAutoConfiguration {

  /** Created by Spring Boot when the auto-configuration applies. */
  public OpenBaoAutoConfiguration() {
    // Nothing to set up: the beans are built on demand.
  }

  /**
   * The default {@code OPENBAO-TRANSIT-SHA256} key wrapper.
   *
   * @return a wrapper over the JDK {@code HttpClient}
   */
  @Bean
  @ConditionalOnMissingBean
  public OpenBaoTransitKeyWrapper openBaoTransitKeyWrapper() {
    return new OpenBaoTransitKeyWrapper();
  }
}
