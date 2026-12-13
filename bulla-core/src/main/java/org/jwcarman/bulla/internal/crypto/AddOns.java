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
    } catch (Exception _) {
      // Exception, not only RuntimeException: an add-on may throw an undeclared checked one.
      throw new BullaConfigurationException(
          noun + " " + className(addOn) + " failed to report its " + what);
    }
  }

  /**
   * Runs an algorithm's startup availability check ({@code checkAvailable}), for built-ins and
   * add-ons alike.
   *
   * @param noun what the algorithm is, for the message
   * @param id its id, for the message
   * @param check the check
   * @throws BullaConfigurationException naming the id, with the check's own message if it reported
   *     a missing algorithm, or without it if it failed in any other way
   */
  public static void checkAvailable(String noun, String id, Runnable check) {
    try {
      check.run();
    } catch (BullaConfigurationException e) {
      throw new BullaConfigurationException(noun + " " + id + " is unavailable: " + e.getMessage());
    } catch (Exception _) {
      // Exception, not only RuntimeException: an add-on may throw an undeclared checked one.
      throw new BullaConfigurationException(noun + " " + id + " failed its availability check");
    }
  }

  /**
   * Calls an add-on on the seal path. Unchecked exceptions pass through unchanged, as the add-on
   * meant them (a backend's {@code KeyServiceUnavailableException}, say); an undeclared checked
   * exception, which no caller could expect, becomes an {@link IllegalStateException} with {@code
   * failure} as its message and no cause, so its type and message do not escape.
   *
   * @param failure the message, naming the add-on's id
   * @param call the call
   * @param <R> the result's type
   * @return the result
   */
  public static <R> R onSeal(String failure, Supplier<R> call) {
    try {
      return call.get();
    } catch (RuntimeException e) {
      throw e;
    } catch (Exception _) {
      throw new IllegalStateException(failure);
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
