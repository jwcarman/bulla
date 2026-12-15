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
package org.jwcarman.bulla.internal;

import java.util.function.BiFunction;
import java.util.function.Function;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.error.CodecException;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.error.RejectedWriterException;

/**
 * Builds the exceptions whose constructors are not public, for the API types in other packages.
 * Each exception installs its factory here in its static initializer; this class makes sure that
 * initializer has run before using the factory. Not part of the public API.
 */
public final class ErrorAccess {

  private static volatile Function<String, RefusedException> refused;

  private static volatile BiFunction<String, Provenance, RejectedWriterException> rejectedWriter;

  private static volatile Function<String, CodecException> codecReturnedNull;

  private ErrorAccess() {}

  /**
   * Installs the factory {@link RefusedException} uses for a message that names a misplaced part.
   *
   * @param factory builds the exception from its message
   */
  public static void installRefused(Function<String, RefusedException> factory) {
    refused = factory;
  }

  /**
   * Installs the factory for {@link RejectedWriterException}.
   *
   * @param factory builds the exception from the kind's purpose and the writer's provenance
   */
  public static void installRejectedWriter(
      BiFunction<String, Provenance, RejectedWriterException> factory) {
    rejectedWriter = factory;
  }

  /**
   * Installs the factory for a {@link CodecException} whose codec returned {@code null}.
   *
   * @param factory builds the exception from the kind's purpose
   */
  public static void installCodecReturnedNull(Function<String, CodecException> factory) {
    codecReturnedNull = factory;
  }

  /**
   * A {@link RefusedException} with a message that names a part given where another was expected.
   *
   * @param message the message
   * @return the exception, to throw
   */
  public static RefusedException refused(String message) {
    initialize(RefusedException.class);
    return refused.apply(message);
  }

  /**
   * A {@link RejectedWriterException} for a kind and the writer it does not accept.
   *
   * @param purpose the kind's purpose or label
   * @param provenance who wrote the value
   * @return the exception, to throw
   */
  public static RejectedWriterException rejectedWriter(String purpose, Provenance provenance) {
    initialize(RejectedWriterException.class);
    return rejectedWriter.apply(purpose, provenance);
  }

  /**
   * A {@link CodecException} for a codec that returned {@code null}.
   *
   * @param purpose the kind's purpose or label
   * @return the exception, to throw
   */
  public static CodecException codecReturnedNull(String purpose) {
    initialize(CodecException.class);
    return codecReturnedNull.apply(purpose);
  }

  private static void initialize(Class<?> type) {
    try {
      Class.forName(type.getName(), true, type.getClassLoader());
    } catch (ClassNotFoundException e) {
      throw new IllegalStateException("cannot initialize " + type.getName(), e);
    }
  }
}
