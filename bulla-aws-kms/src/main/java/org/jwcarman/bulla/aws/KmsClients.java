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
package org.jwcarman.bulla.aws;

import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import org.jwcarman.bulla.error.KeyServiceUnavailableException;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.kms.KmsClient;

/**
 * One {@link KmsClient} per Region, created on first use by a factory and kept. A factory that
 * returns {@code null} makes the call fail with {@link KeyServiceUnavailableException}.
 * Thread-safe.
 */
final class KmsClients {

  private final Function<Region, KmsClient> factory;
  private final Map<Region, KmsClient> clients = new ConcurrentHashMap<>();

  KmsClients(Function<Region, KmsClient> factory) {
    this.factory = Objects.requireNonNull(factory, "clients");
  }

  /** The client for the ARN's Region. */
  KmsClient client(KmsArn arn, String keyName) {
    var client = clients.computeIfAbsent(Region.of(arn.region()), factory);
    if (client == null) {
      throw new KeyServiceUnavailableException(
          keyName, new IllegalStateException("the KmsClient factory returned null"));
    }
    return client;
  }

  /** The number of Region clients created so far. */
  int count() {
    return clients.size();
  }
}
