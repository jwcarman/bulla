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
import org.jwcarman.bulla.Opener;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.internal.ErrorAccess;

/**
 * Thrown by {@link Opener#open} when an envelope authenticated in full (its header, every frame and
 * any signature verified) but was written by someone the kind does not accept: a signer outside its
 * {@code writtenBy} identities, or no signer at all where the kind names its writers.
 *
 * <p>Unlike {@link RefusedException} this names the writer, and that is safe: the writer is the
 * verified one, and the caller is entitled to know it. A person who trusts that writer can endorse
 * the envelope with {@code Sealer.endorse(...)}, or delete it.
 *
 * <pre>{@code
 * try {
 *   return opener.open(ref, envelope);
 * } catch (RejectedWriterException e) {
 *   audit.rejected(ref, e.provenance());
 *   throw e;
 * }
 * }</pre>
 */
public final class RejectedWriterException extends BullaException {

  private static final long serialVersionUID = 1L;

  private final transient Provenance provenance;

  // Not caught: if anything installed a factory first, this class fails to initialize, loudly.
  static {
    ErrorAccess.installRejectedWriter(RejectedWriterException::new);
  }

  RejectedWriterException(String purpose, Provenance provenance) {
    super(message(purpose, provenance), null);
    this.provenance = Objects.requireNonNull(provenance, "provenance");
  }

  /**
   * The verified writer of the envelope: {@link Provenance.Signed} for a trusted signer the kind
   * does not accept, {@link Provenance.Unsigned} for an unsigned envelope.
   *
   * @return the writer
   */
  public Provenance provenance() {
    return provenance;
  }

  private static String message(String purpose, Provenance provenance) {
    String writer =
        provenance instanceof Provenance.Signed signed ? signed.identity() : "an unsigned writer";
    return "kind '"
        + purpose
        + "': written by "
        + writer
        + ", which the kind does not accept; a person can endorse it with Sealer.endorse(...) or"
        + " delete it";
  }
}
