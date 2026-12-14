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
import org.jwcarman.bulla.openbao.client.OpenBaoClient;

/**
 * An {@link OpenBaoClient} made on first use and then kept: {@link #ENVIRONMENT} is the one that
 * the wrappers' and the holder's no-argument constructors share, made with {@link
 * OpenBaoClient#fromEnvironment()}, which never fails for configuration. Thread-safe.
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
   */
  synchronized OpenBaoClient get() {
    if (client == null) {
      client = factory.get();
    }
    return client;
  }
}
