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

import org.jwcarman.bulla.gcp.GcpKmsKeyHolder;
import org.jwcarman.bulla.gcp.GcpKmsKeyWrapper;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/**
 * Contributes the {@code GCP-KMS-SHA256} key wrapper, and the holder of ML-KEM and ML-DSA private
 * keys in Cloud KMS ({@code private-key-ref}), when {@code bulla-gcp-kms} and the Cloud KMS client
 * are on the classpath.
 *
 * <p>Each default creates one client on first use, with Application Default Credentials. For other
 * credentials, transports or endpoints, define your own {@link GcpKmsKeyWrapper} bean with {@code
 * new GcpKmsKeyWrapper(client)}, or {@link GcpKmsKeyHolder} bean with {@code new
 * GcpKmsKeyHolder(client)}: each replaces its default.
 */
@AutoConfiguration(before = BullaAutoConfiguration.class)
@ConditionalOnClass(
    value = GcpKmsKeyWrapper.class,
    name = "com.google.cloud.kms.v1.KeyManagementServiceClient")
public class GcpKmsAutoConfiguration {

  /** Created by Spring Boot when the auto-configuration applies. */
  public GcpKmsAutoConfiguration() {
    // Nothing to set up: the beans are built on demand.
  }

  /**
   * The default {@code GCP-KMS-SHA256} key wrapper.
   *
   * @return a wrapper over a client created on first use
   */
  @Bean
  @ConditionalOnMissingBean
  public GcpKmsKeyWrapper gcpKmsKeyWrapper() {
    return new GcpKmsKeyWrapper();
  }

  /**
   * The default holder of ML-KEM and ML-DSA private keys in Cloud KMS.
   *
   * @return a holder over a client created on first use
   */
  @Bean
  @ConditionalOnMissingBean
  public GcpKmsKeyHolder gcpKmsKeyHolder() {
    return new GcpKmsKeyHolder();
  }
}
