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

import java.util.Objects;
import org.jwcarman.bulla.config.ValueCodec;
import org.jwcarman.bulla.internal.ErrorAccess;

/**
 * Thrown when a kind's {@link ValueCodec} fails: it threw, or returned {@code null}. The message
 * names the purpose and the failure's class name only, and the failure is never chained, since a
 * codec's own messages (a JSON parser's especially) can quote the value.
 */
public final class CodecException extends BullaException {

  private static final long serialVersionUID = 1L;

  // Not caught: if anything installed a factory first, this class fails to initialize, loudly.
  static {
    ErrorAccess.installCodecReturnedNull(CodecException::returnedNull);
  }

  /**
   * Creates the exception for a codec that threw.
   *
   * @param purpose the purpose of the kind whose codec failed
   * @param cause what the codec threw; only its class name is kept
   */
  public CodecException(String purpose, Throwable cause) {
    this(
        "value codec for '"
            + purpose
            + "' failed: "
            + Objects.requireNonNull(cause, "cause").getClass().getName());
  }

  private CodecException(String message) {
    super(message, null);
  }

  /**
   * Creates the exception for a codec that returned {@code null}.
   *
   * @param purpose the purpose of the kind whose codec returned {@code null}
   * @return the exception
   */
  static CodecException returnedNull(String purpose) {
    return new CodecException("value codec for '" + purpose + "' returned null");
  }
}
