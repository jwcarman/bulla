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

import java.util.Objects;

/**
 * Who wrote an opened envelope: a trusted key whose signature over the header, the context and
 * every frame of the body verified, or nobody, when the key that opened it accepts unsigned
 * envelopes. A signature does not name the recipient key, so a reader can forward a writer's
 * envelope, unchanged, onto another key it is configured with, and it still names that writer.
 */
public sealed interface Provenance permits Provenance.Signed, Provenance.Unsigned {

  /**
   * A writer signature over the header and the body verified under a trusted, non-forbidden key.
   *
   * @param identity the identity, signer or verifier, that owns the key
   * @param sid the signer id
   * @param alg the signature algorithm, such as {@code ML-DSA-65}
   */
  record Signed(String identity, String sid, String alg) implements Provenance {
    /** Rejects nulls. */
    public Signed {
      Objects.requireNonNull(identity, "identity");
      Objects.requireNonNull(sid, "sid");
      Objects.requireNonNull(alg, "alg");
    }
  }

  /** The envelope carries no signature and its key's policy allows that. */
  record Unsigned() implements Provenance {}
}
