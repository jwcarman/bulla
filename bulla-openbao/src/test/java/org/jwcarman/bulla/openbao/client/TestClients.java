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
package org.jwcarman.bulla.openbao.client;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/** Test access to the client's package-private settings, for tests in other packages. */
public final class TestClients {

  private TestClients() {}

  /** A builder for {@link FakeTransit#ADDRESS} over {@code transport}, retrying without a pause. */
  public static OpenBaoClient.Builder builder(HttpTransport transport, Clock clock) {
    return OpenBaoClient.builder()
        .address(FakeTransit.ADDRESS)
        .transport(transport)
        .clock(clock)
        .retryDelay(Duration.ZERO);
  }

  /** OpenBao answered {@code status} with {@code errors}. */
  public static OpenBaoException status(int status, List<String> errors) {
    return OpenBaoException.status(status, errors);
  }

  /** A success this client cannot read. */
  public static OpenBaoException malformed(int status) {
    return OpenBaoException.malformed(status, "a test body");
  }

  /** No answer. */
  public static OpenBaoException noResponse(Throwable cause) {
    return OpenBaoException.noResponse(cause);
  }

  /** {@code failure} during a login. */
  public static OpenBaoAuthException login(OpenBaoException failure) {
    return OpenBaoAuthException.login(failure);
  }

  /** A client from the given environment only. */
  public static OpenBaoClient fromEnvironment(Map<String, String> environment) {
    return OpenBaoClient.builder().fromEnvironment(environment).build();
  }
}
