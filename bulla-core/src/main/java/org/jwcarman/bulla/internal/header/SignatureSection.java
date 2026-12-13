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
package org.jwcarman.bulla.internal.header;

import java.util.Arrays;
import java.util.Objects;

/** The signature section of a header (§6.2): either absent or a sealed writer signature. */
public sealed interface SignatureSection permits SignatureSection.Absent, SignatureSection.Present {

  /** No signature. */
  record Absent() implements SignatureSection {}

  /**
   * A signature: algorithm, signer id, per-signature salt and the length of the encrypted
   * signature, which follows the final frame (spec section 9).
   */
  record Present(String sigAlg, String sid, byte[] sigSalt, int encSigLength)
      implements SignatureSection {

    static final int SALT_LENGTH = 32;

    /** The largest {@code encSigLength}, the {@code u16} maximum. */
    public static final int MAX_ENC_SIG_LENGTH = 65535;

    public Present {
      Objects.requireNonNull(sigAlg);
      Objects.requireNonNull(sid);
      if (sigSalt.length != SALT_LENGTH) {
        throw new IllegalArgumentException("sigSalt must be 32 bytes");
      }
      if (encSigLength < 0 || encSigLength > MAX_ENC_SIG_LENGTH) {
        throw new IllegalArgumentException("encSigLength must fit a u16");
      }
      sigSalt = sigSalt.clone();
    }

    @Override
    public byte[] sigSalt() {
      return sigSalt.clone();
    }

    @Override
    public boolean equals(Object other) {
      return other instanceof Present that
          && sigAlg.equals(that.sigAlg)
          && sid.equals(that.sid)
          && Arrays.equals(sigSalt, that.sigSalt)
          && encSigLength == that.encSigLength;
    }

    @Override
    public int hashCode() {
      return Objects.hash(sigAlg, sid, Arrays.hashCode(sigSalt), encSigLength);
    }

    @Override
    public String toString() {
      return "Present[sigAlg=" + sigAlg + ", sid=" + sid + ", encSig=" + encSigLength + " bytes]";
    }
  }
}
