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

import java.util.function.Supplier;
import org.jwcarman.bulla.BullaConfigurationException;

/** Reads what an add-on reports about itself at startup, naming its class if that fails. */
public final class AddOns {

  private AddOns() {}

  /**
   * Reads a value an add-on reports about itself, such as its id or a length.
   *
   * @param noun what the add-on is, for the message
   * @param addOn the add-on
   * @param what the value, for the message
   * @param getter reads the value
   * @param <R> the value's type
   * @return the value
   * @throws BullaConfigurationException naming the add-on's class if the getter throws
   */
  public static <R> R report(String noun, Object addOn, String what, Supplier<R> getter) {
    try {
      return getter.get();
    } catch (RuntimeException _) {
      throw new BullaConfigurationException(
          noun + " " + className(addOn) + " failed to report its " + what);
    }
  }

  /**
   * Names an add-on by its class, for configuration errors.
   *
   * @param addOn the add-on
   * @return its class name
   */
  public static String className(Object addOn) {
    return addOn.getClass().getName();
  }
}
