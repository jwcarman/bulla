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
package org.jwcarman.bulla.openbao;

import java.util.Objects;
import java.util.function.Supplier;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.openbao.client.OpenBaoClient;

/**
 * An {@link OpenBaoClient} made on first use and then kept: {@link #ENVIRONMENT} is the one that
 * the wrappers' and the holder's no-argument constructors share, made with {@link
 * OpenBaoClient#fromEnvironment()}. A failed attempt keeps nothing, so the next use tries again.
 * Thread-safe.
 */
final class SharedClient {

  /** The process's client from the environment, shared by every OpenBao wrapper and holder. */
  static final SharedClient ENVIRONMENT = new SharedClient(OpenBaoClient::fromEnvironment);

  private final Supplier<OpenBaoClient> factory;
  private OpenBaoClient client;

  SharedClient(Supplier<OpenBaoClient> factory) {
    this.factory = factory;
  }

  /** A client that is already made. */
  static SharedClient of(OpenBaoClient client) {
    var shared = new SharedClient(null);
    shared.client = Objects.requireNonNull(client, "client");
    return shared;
  }

  /**
   * The client, made now if it was not yet.
   *
   * @return the client
   * @throws BullaConfigurationException if the environment holds a value the client cannot use; the
   *     message names the setting, never a credential
   */
  synchronized OpenBaoClient get() {
    if (client == null) {
      try {
        client = factory.get();
      } catch (IllegalArgumentException e) {
        throw new BullaConfigurationException(
            "the OpenBao client from the environment (BAO_ADDR, BAO_TOKEN, BAO_NAMESPACE,"
                + " BAO_CACERT): "
                + e.getMessage(),
            e);
      }
    }
    return client;
  }
}
