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
 * Root of the exceptions Bulla throws about keys, configuration and envelopes.
 *
 * <p>Only six kinds of {@code BullaException} are distinguishable to callers, so a failure never
 * reveals more than the caller is entitled to know: {@link RefusedException}, {@link
 * RejectedWriterException} (the one failure that names something: the verified writer of an
 * envelope that authenticated in full), {@link KeyServiceUnavailableException}, {@link
 * KeyUnusableException}, {@link ConfigurationException} and {@link CodecException}.
 *
 * <p>Bulla also throws standard exceptions that are about the caller's own request, never about
 * what an envelope contains: {@link IllegalStateException} for an operation this instance refuses
 * by configuration (for example a {@code vouch} while the audit logger does not record {@code
 * INFO}) and for an envelope larger than a caller's {@code maxBytes} (from {@code openVerified},
 * after the header authenticates and before any frame does); {@code UncheckedIOException} when the
 * stream given to {@code opening()} or another streaming method fails to read or write; and {@link
 * NullPointerException} or {@link IllegalArgumentException} for invalid arguments.
 */
public abstract sealed class BullaException extends RuntimeException
    permits RefusedException,
        KeyServiceUnavailableException,
        KeyUnusableException,
        ConfigurationException,
        CodecException,
        RejectedWriterException {

  private static final long serialVersionUID = 1L;

  BullaException(String message, Throwable cause) {
    super(message, cause);
  }
}
