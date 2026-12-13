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
package org.jwcarman.bulla.spi;

/**
 * Thrown by {@link DataCipher#open} when a ciphertext does not authenticate. It carries no message,
 * no cause and no stack trace, so it cannot become an oracle; core turns it into the generic open
 * failure.
 */
public final class AuthenticationException extends Exception {

  private static final long serialVersionUID = 1L;

  /** Creates the exception: no message, no cause, no stack trace. */
  public AuthenticationException() {
    super(null, null, false, false);
  }
}
