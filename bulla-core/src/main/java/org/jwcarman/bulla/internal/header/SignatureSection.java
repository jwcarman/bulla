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

  /** A signature: algorithm, signer id, per-signature salt and the encrypted signature. */
  record Present(String sigAlg, String sid, byte[] sigSalt, byte[] encSig)
      implements SignatureSection {

    static final int SALT_LENGTH = 32;

    public Present {
      Objects.requireNonNull(sigAlg);
      Objects.requireNonNull(sid);
      if (sigSalt.length != SALT_LENGTH) {
        throw new IllegalArgumentException("sigSalt must be 32 bytes");
      }
      sigSalt = sigSalt.clone();
      encSig = encSig.clone();
    }

    @Override
    public byte[] sigSalt() {
      return sigSalt.clone();
    }

    @Override
    public byte[] encSig() {
      return encSig.clone();
    }

    @Override
    public boolean equals(Object other) {
      return other instanceof Present(String otherAlg, String otherSid, byte[] salt, byte[] sig)
          && sigAlg.equals(otherAlg)
          && sid.equals(otherSid)
          && Arrays.equals(sigSalt, salt)
          && Arrays.equals(encSig, sig);
    }

    @Override
    public int hashCode() {
      return Objects.hash(sigAlg, sid, Arrays.hashCode(sigSalt), Arrays.hashCode(encSig));
    }

    @Override
    public String toString() {
      return "Present[sigAlg=" + sigAlg + ", sid=" + sid + ", encSig=" + encSig.length + " bytes]";
    }
  }
}
