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
package org.jwcarman.bulla.hibernate.binding;

import java.util.Set;
import java.util.UUID;

/**
 * The text form of a key part or tenant, as it enters a sealed value's context. These forms are a
 * frozen contract: a value sealed under one form opens only under the same form, so they never
 * change. {@code String} is itself; {@code UUID} is its canonical lower-case form; {@code int},
 * {@code long} and {@code short} (and their wrappers) are decimal. Nothing else has a text form:
 * dates, enums and the rest are refused when the application starts.
 */
public final class TextForms {

  private static final Set<Class<?>> SUPPORTED =
      Set.of(
          String.class,
          UUID.class,
          int.class,
          Integer.class,
          long.class,
          Long.class,
          short.class,
          Short.class);

  private TextForms() {}

  /**
   * Whether values of a type have a text form.
   *
   * @param type the Java type of a key part or tenant
   * @return true for {@code String}, {@code UUID}, {@code int}, {@code long}, {@code short} and
   *     their wrappers
   */
  public static boolean supports(Class<?> type) {
    return SUPPORTED.contains(type);
  }

  /**
   * The text form of a value.
   *
   * @param value a key part or tenant value
   * @return its text form
   * @throws IllegalArgumentException if the value is null or its type has no text form; the message
   *     names the type, never the value
   */
  public static String text(Object value) {
    if (value == null) {
      throw new IllegalArgumentException("a key part or tenant is null");
    }
    if (!supports(value.getClass())) {
      throw new IllegalArgumentException(
          "a "
              + value.getClass().getSimpleName()
              + " has no text form for a sealed value's context");
    }
    return value.toString();
  }
}
