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

import io.micrometer.core.instrument.MeterRegistry;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.BullaBuilder;
import org.jwcarman.bulla.refresh.StaleListener;
import org.jwcarman.bulla.spi.DataCipher;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.PrivateKeyHolder;
import org.jwcarman.bulla.spi.SignatureScheme;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Builds the application's {@link Bulla} from the {@code bulla.*} properties, unless the
 * application defines its own.
 *
 * <p>Every {@link KeyWrapper}, {@link DataCipher}, {@link SignatureScheme} and {@link
 * PrivateKeyHolder} bean is registered with the builder explicitly, which takes precedence over the
 * same id found through {@code ServiceLoader}; the backend modules' own auto-configurations
 * contribute their wrappers this way. Registering an add-on does not enable it: keys, signers and
 * {@code bulla.allow.ciphers} still decide what is used. {@link BullaBuilderCustomizer} beans run
 * last.
 *
 * <p>Stale reads go to the application's {@link StaleListener} bean if it has one; otherwise, when
 * Micrometer is on the classpath and a {@link MeterRegistry} bean exists, to a {@link
 * MicrometerStaleListener} counting {@value MicrometerStaleListener#METER}; otherwise Bulla logs
 * them. An open-only {@code Bulla} accepts a listener and never calls it.
 *
 * <p>An invalid configuration fails startup with a {@code ConfigurationException} naming the entry
 * and setting at fault, never a value.
 */
@AutoConfiguration(
    afterName = {
      "org.springframework.boot.micrometer.metrics.autoconfigure.MetricsAutoConfiguration",
      "org.springframework.boot.micrometer.metrics.autoconfigure.CompositeMeterRegistryAutoConfiguration"
    })
@EnableConfigurationProperties(BullaProperties.class)
public class BullaAutoConfiguration {

  /** Created by Spring Boot when the auto-configuration applies. */
  public BullaAutoConfiguration() {
    // Nothing to set up: the beans are built on demand.
  }

  /**
   * The application's {@link Bulla}.
   *
   * @param properties the {@code bulla.*} properties
   * @param keyWrappers key wrapper beans, registered explicitly
   * @param dataCiphers data cipher beans, registered explicitly
   * @param signatureSchemes signature scheme beans, registered explicitly
   * @param privateKeyHolders private key holder beans, registered explicitly
   * @param staleListener the application's stale listener, or the Micrometer one; without either,
   *     Bulla logs stale reads
   * @param customizers applied after the properties, in order
   * @return the validated instance
   */
  @Bean
  @ConditionalOnMissingBean
  public Bulla bulla(
      BullaProperties properties,
      ObjectProvider<KeyWrapper> keyWrappers,
      ObjectProvider<DataCipher> dataCiphers,
      ObjectProvider<SignatureScheme> signatureSchemes,
      ObjectProvider<PrivateKeyHolder> privateKeyHolders,
      ObjectProvider<StaleListener> staleListener,
      ObjectProvider<BullaBuilderCustomizer> customizers) {
    BullaBuilder builder = Bulla.builder();
    properties.applyTo(builder);
    keyWrappers.orderedStream().forEach(builder::keyWrapper);
    dataCiphers.orderedStream().forEach(builder::dataCipher);
    signatureSchemes.orderedStream().forEach(builder::signatureScheme);
    privateKeyHolders.orderedStream().forEach(builder::privateKeyHolder);
    staleListener.ifAvailable(builder::staleListener);
    customizers.orderedStream().forEach(customizer -> customizer.customize(builder));
    return builder.build();
  }

  /** Counts stale reads in Micrometer, only when the application has it. */
  @Configuration(proxyBeanMethods = false)
  @ConditionalOnClass(MeterRegistry.class)
  static class MicrometerStaleListenerConfiguration {

    /**
     * Counts stale reads, unless the application has its own listener.
     *
     * @param registry the application's meter registry
     * @return the listener
     */
    @Bean
    @ConditionalOnBean(MeterRegistry.class)
    @ConditionalOnMissingBean(StaleListener.class)
    MicrometerStaleListener bullaStaleListener(MeterRegistry registry) {
      return new MicrometerStaleListener(registry);
    }
  }
}
