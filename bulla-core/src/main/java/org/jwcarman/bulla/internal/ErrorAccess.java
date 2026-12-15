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

import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiFunction;
import java.util.function.Function;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.error.CodecException;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.error.RejectedWriterException;

/**
 * Builds the exceptions whose constructors are not public, for the API types in other packages.
 * Each exception installs its factory here, once, in its static initializer; this class makes sure
 * that initializer has run before using the factory. A second install is refused, so code that
 * installs a factory first makes the exception class fail to initialize rather than silently
 * replacing it. Not part of the public API.
 */
public final class ErrorAccess {

  private static final AtomicReference<Function<String, RefusedException>> REFUSED =
      new AtomicReference<>();

  private static final AtomicReference<BiFunction<String, Provenance, RejectedWriterException>>
      REJECTED_WRITER = new AtomicReference<>();

  private static final AtomicReference<Function<String, CodecException>> CODEC_RETURNED_NULL =
      new AtomicReference<>();

  private ErrorAccess() {}

  /**
   * Installs the factory {@link RefusedException} uses for a message that names a misplaced part.
   * Only {@code RefusedException} calls this, once.
   *
   * @param factory builds the exception from its message
   * @throws NullPointerException if {@code factory} is {@code null}
   * @throws IllegalStateException if a factory is already installed
   */
  public static void installRefused(Function<String, RefusedException> factory) {
    install(REFUSED, factory, RefusedException.class);
  }

  /**
   * Installs the factory for {@link RejectedWriterException}. Only {@code RejectedWriterException}
   * calls this, once.
   *
   * @param factory builds the exception from the kind's purpose and the writer's provenance
   * @throws NullPointerException if {@code factory} is {@code null}
   * @throws IllegalStateException if a factory is already installed
   */
  public static void installRejectedWriter(
      BiFunction<String, Provenance, RejectedWriterException> factory) {
    install(REJECTED_WRITER, factory, RejectedWriterException.class);
  }

  /**
   * Installs the factory for a {@link CodecException} whose codec returned {@code null}. Only
   * {@code CodecException} calls this, once.
   *
   * @param factory builds the exception from the kind's purpose
   * @throws NullPointerException if {@code factory} is {@code null}
   * @throws IllegalStateException if a factory is already installed
   */
  public static void installCodecReturnedNull(Function<String, CodecException> factory) {
    install(CODEC_RETURNED_NULL, factory, CodecException.class);
  }

  /**
   * A {@link RefusedException} with a message that names a part given where another was expected.
   *
   * @param message the message
   * @return the exception, to throw
   */
  public static RefusedException refused(String message) {
    initialize(RefusedException.class);
    return REFUSED.get().apply(message);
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
    return REJECTED_WRITER.get().apply(purpose, provenance);
  }

  /**
   * A {@link CodecException} for a codec that returned {@code null}.
   *
   * @param purpose the kind's purpose or label
   * @return the exception, to throw
   */
  public static CodecException codecReturnedNull(String purpose) {
    initialize(CodecException.class);
    return CODEC_RETURNED_NULL.get().apply(purpose);
  }

  private static <T> void install(AtomicReference<T> slot, T factory, Class<?> type) {
    Objects.requireNonNull(factory, "factory");
    if (!slot.compareAndSet(null, factory)) {
      throw new IllegalStateException(
          "the "
              + type.getSimpleName()
              + " factory is already installed; only "
              + type.getSimpleName()
              + " installs it, once, and nothing else may call ErrorAccess.install*");
    }
  }

  private static void initialize(Class<?> type) {
    try {
      Class.forName(type.getName(), true, type.getClassLoader());
    } catch (ClassNotFoundException e) {
      throw new IllegalStateException("cannot initialize " + type.getName(), e);
    }
  }
}
