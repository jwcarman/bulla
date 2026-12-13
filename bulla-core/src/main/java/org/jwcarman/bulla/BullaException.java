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
package org.jwcarman.bulla;

/**
 * Root of every exception Bulla throws on purpose.
 *
 * <p>Only four kinds are distinguishable to callers, so a failure never reveals more than the
 * caller is entitled to know: {@link EnvelopeOpenException}, {@link
 * KeyServiceUnavailableException}, {@link KeyUnusableException} and {@link
 * BullaConfigurationException}.
 */
public abstract sealed class BullaException extends RuntimeException
    permits EnvelopeOpenException,
        KeyServiceUnavailableException,
        KeyUnusableException,
        BullaConfigurationException {

  private static final long serialVersionUID = 1L;

  BullaException(String message, Throwable cause) {
    super(message, cause);
  }
}
