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
 * Thrown when Bulla is configured incorrectly. The message names the offending configuration entry
 * and never contains key bytes.
 */
public final class BullaConfigurationException extends BullaException {

  private static final long serialVersionUID = 1L;

  /**
   * Creates the exception.
   *
   * @param message names the configuration entry at fault
   */
  public BullaConfigurationException(String message) {
    super(message, null);
  }

  /**
   * Creates the exception with the failure behind it, such as the {@code NoSuchAlgorithmException}
   * of a provider that lacks an algorithm.
   *
   * @param message names the configuration entry or algorithm at fault
   * @param cause the failure behind it; it must carry nothing derived from an envelope or a secret
   */
  public BullaConfigurationException(String message, Throwable cause) {
    super(message, cause);
  }
}
