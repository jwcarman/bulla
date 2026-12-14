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
package org.jwcarman.bulla.gcp;

import com.google.cloud.kms.v1.KeyManagementServiceClient;
import com.google.cloud.kms.v1.KeyManagementServiceSettings;
import java.io.IOException;
import org.jwcarman.bulla.KeyServiceUnavailableException;

/**
 * One {@link KeyManagementServiceClient}, created on first use and kept, so that discovering the
 * module with {@code ServiceLoader} loads no credentials. One client serves every location. A
 * failure to create it (no Application Default Credentials, for one) fails the call with {@link
 * KeyServiceUnavailableException} and is tried again on the next call. Thread-safe.
 */
final class KmsClient {

  /** Creates the client from the settings the module uses by default. */
  @FunctionalInterface
  interface Factory {
    KeyManagementServiceClient create(KeyManagementServiceSettings settings) throws IOException;
  }

  private final Factory factory;
  private KeyManagementServiceClient client;

  KmsClient(Factory factory) {
    this.factory = factory;
  }

  /**
   * The client. The default settings use Application Default Credentials and the HTTP/JSON
   * transport, which (with Conscrypt left out, as this module's dependencies do) runs over the
   * JDK's own TLS stack; on JDK 25 that offers the hybrid post-quantum group X25519MLKEM768 by
   * default.
   */
  synchronized KeyManagementServiceClient get(String keyName) {
    if (client == null) {
      try {
        client = factory.create(KeyManagementServiceSettings.newHttpJsonBuilder().build());
      } catch (IOException e) {
        throw new KeyServiceUnavailableException(keyName, e);
      }
    }
    return client;
  }
}
