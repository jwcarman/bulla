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
package org.jwcarman.bulla.internal.engine;

import java.io.Serial;
import java.util.Objects;
import org.jwcarman.bulla.Provenance;

/**
 * Signals that an envelope authenticated in full but was written by a writer the kind's rule does
 * not accept. The public openers turn it into a {@code RejectedWriterException} that names the
 * kind; it never reaches a caller as it is.
 */
public final class WriterNotAccepted extends RuntimeException {

  @Serial private static final long serialVersionUID = 1L;

  private final transient Provenance provenance;

  WriterNotAccepted(Provenance provenance) {
    super("writer not accepted", null, false, false);
    this.provenance = Objects.requireNonNull(provenance, "provenance");
  }

  /** The verified writer. */
  public Provenance provenance() {
    return provenance;
  }
}
