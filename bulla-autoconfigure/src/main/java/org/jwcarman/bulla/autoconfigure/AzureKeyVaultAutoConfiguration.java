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

import org.jwcarman.bulla.azure.AzureKeyVaultKeyWrapper;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/**
 * Contributes the {@code AZURE-KV-AES-256-GCM-SHA256} and {@code AZURE-KV-AES-256-GCM-SHA384} key
 * wrappers when {@code bulla-azure-keyvault} and the Azure Key Vault client are on the classpath.
 *
 * <p>The defaults use {@code DefaultAzureCredential} and the JDK's HTTP client, created on first
 * use. For another credential or HTTP client, define your own {@link
 * AzureKeyVaultKeyWrapper.Sha256} or {@link AzureKeyVaultKeyWrapper.Sha384} bean with {@code new
 * AzureKeyVaultKeyWrapper.Sha256(credential, httpClient)}: it replaces that default.
 */
@AutoConfiguration(before = BullaAutoConfiguration.class)
@ConditionalOnClass(
    value = AzureKeyVaultKeyWrapper.class,
    name = "com.azure.security.keyvault.keys.cryptography.CryptographyClient")
public class AzureKeyVaultAutoConfiguration {

  /** Created by Spring Boot when the auto-configuration applies. */
  public AzureKeyVaultAutoConfiguration() {
    // Nothing to set up: the bean is built on demand.
  }

  /**
   * The default {@code AZURE-KV-AES-256-GCM-SHA256} key wrapper.
   *
   * @return a wrapper over a credential and HTTP client created on first use
   */
  @Bean
  @ConditionalOnMissingBean
  public AzureKeyVaultKeyWrapper.Sha256 azureKeyVaultKeyWrapper() {
    return new AzureKeyVaultKeyWrapper.Sha256();
  }

  /**
   * The default {@code AZURE-KV-AES-256-GCM-SHA384} key wrapper.
   *
   * @return a wrapper over a credential and HTTP client created on first use
   */
  @Bean
  @ConditionalOnMissingBean
  public AzureKeyVaultKeyWrapper.Sha384 azureKeyVaultSha384KeyWrapper() {
    return new AzureKeyVaultKeyWrapper.Sha384();
  }
}
