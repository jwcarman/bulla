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
package org.jwcarman.bulla.error;

/**
 * Thrown when a configured key exists but cannot be used, for example because it is disabled,
 * deleted or denied to the caller. Retrying will not help until the key is fixed.
 */
public final class KeyUnusableException extends BullaException {

  private static final long serialVersionUID = 1L;

  /**
   * Creates the exception.
   *
   * @param keyName the configured name of the key, never key material
   * @param cause the underlying failure
   */
  public KeyUnusableException(String keyName, Throwable cause) {
    super("key '" + keyName + "' is unusable", cause);
  }
}
