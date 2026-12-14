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

import org.jwcarman.bulla.aws.AwsKmsKeyHolder;
import org.jwcarman.bulla.aws.AwsKmsKeyWrapper;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/**
 * Contributes the {@code AWS-KMS-AES-256-GCM-SHA256} and {@code AWS-KMS-AES-256-GCM-SHA384} key
 * wrappers, and the holder of ML-KEM and ML-DSA private keys in KMS ({@code private-key-ref}), when
 * {@code bulla-aws-kms} and the AWS SDK's KMS client are on the classpath.
 *
 * <p>Each default builds one KMS client per Region with the SDK's default credentials chain. For
 * other credentials, HTTP clients or endpoints, define your own {@link AwsKmsKeyWrapper.Sha256} or
 * {@link AwsKmsKeyWrapper.Sha384} bean with {@code new AwsKmsKeyWrapper.Sha256(region -> client)},
 * or {@link AwsKmsKeyHolder} bean with {@code new AwsKmsKeyHolder(region -> client)}: each replaces
 * its default. A single {@code KmsClient} bean is not used, because a client serves one Region and
 * each key's {@code call-as} chooses its own.
 */
@AutoConfiguration(before = BullaAutoConfiguration.class)
@ConditionalOnClass(
    value = AwsKmsKeyWrapper.class,
    name = "software.amazon.awssdk.services.kms.KmsClient")
public class AwsKmsAutoConfiguration {

  /** Created by Spring Boot when the auto-configuration applies. */
  public AwsKmsAutoConfiguration() {
    // Nothing to set up: the beans are built on demand.
  }

  /**
   * The default {@code AWS-KMS-AES-256-GCM-SHA256} key wrapper.
   *
   * @return a wrapper over the SDK's default clients
   */
  @Bean
  @ConditionalOnMissingBean
  public AwsKmsKeyWrapper.Sha256 awsKmsKeyWrapper() {
    return new AwsKmsKeyWrapper.Sha256();
  }

  /**
   * The default {@code AWS-KMS-AES-256-GCM-SHA384} key wrapper.
   *
   * @return a wrapper over the SDK's default clients
   */
  @Bean
  @ConditionalOnMissingBean
  public AwsKmsKeyWrapper.Sha384 awsKmsSha384KeyWrapper() {
    return new AwsKmsKeyWrapper.Sha384();
  }

  /**
   * The default holder of ML-KEM and ML-DSA private keys in AWS KMS.
   *
   * @return a holder over the SDK's default clients
   */
  @Bean
  @ConditionalOnMissingBean
  public AwsKmsKeyHolder awsKmsKeyHolder() {
    return new AwsKmsKeyHolder();
  }
}
