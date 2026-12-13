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
package org.jwcarman.bulla.internal.crypto;

import java.security.GeneralSecurityException;
import org.jwcarman.bulla.BullaConfigurationException;

/**
 * Converts the checked exceptions of JCE calls into unchecked failures. A service lookup ({@code
 * getInstance}) is kept apart from the work done with the service: a provider that lacks the
 * service is a {@link BullaConfigurationException} naming it, never an authentication failure or a
 * generic open failure (spec section 10).
 */
public final class Jce {

  /** A JCE operation that may throw a checked security exception. */
  @FunctionalInterface
  public interface Call<T> {
    T run() throws GeneralSecurityException;
  }

  private Jce() {}

  /**
   * Runs {@code call}, wrapping any {@link GeneralSecurityException} in an {@link
   * IllegalStateException} carrying {@code failure} as its message.
   */
  public static <T> T call(String failure, Call<T> call) {
    try {
      return call.run();
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(failure, e);
    }
  }

  /**
   * Looks up a JCA service, reporting a provider that lacks it as a configuration error.
   *
   * @param type the service type, such as {@code Cipher}, for the message
   * @param algorithm the algorithm, such as {@code ChaCha20-Poly1305}, for the message
   * @param lookup the {@code getInstance} call, and nothing else
   * @param <T> the service's type
   * @return the service
   * @throws BullaConfigurationException naming the type and algorithm if no installed provider
   *     offers it
   */
  public static <T> T lookup(String type, String algorithm, Call<T> lookup) {
    try {
      return lookup.run();
    } catch (GeneralSecurityException _) {
      throw new BullaConfigurationException(
          type + " " + algorithm + " is not available from any installed security provider");
    }
  }
}
