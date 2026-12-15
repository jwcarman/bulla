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

import java.io.IOException;
import java.io.InputStream;

/**
 * Reads a value's plaintext from a streamed open: the lambda of {@link ByteOpener#open(Object,
 * InputStream, BodyReader)} and {@link ByteOpener#openBody(Object, Header, InputStream,
 * BodyReader)}. Each frame is authenticated before this sees it. Return what you computed, or the
 * byte count: {@code body -> body.transferTo(out)} gives an {@code Opened<Long>}.
 *
 * <pre>{@code
 * Opened<Report> opened = opener.open(ref, in, body -> Report.parse(body));
 * }</pre>
 *
 * <p>It may stop reading early: Bulla reads and checks the rest once it returns. Closing {@code
 * body} is allowed and does nothing.
 *
 * @param <T> what it computes
 */
@FunctionalInterface
public interface BodyReader<T> {

  /**
   * Reads the plaintext.
   *
   * @param body the authenticated plaintext; never keep it past this call
   * @return what it computed, which becomes {@link Opened#value()}; never {@code null}
   * @throws IOException if reading or writing elsewhere fails; Bulla passes it through as it is
   */
  T read(InputStream body) throws IOException;
}
