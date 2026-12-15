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

import java.util.Optional;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.internal.crypto.CheckedCipher;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.internal.sig.SigInput;

/**
 * An authenticated envelope header: the slot unwrapped, the header MAC and the commitment verified
 * and the signer allowlist and signature policy applied. A signature covers the body, so it is
 * checked only with the body: {@code signature} says how, and until then {@code provenance} is the
 * writer the header claims. The data key lives in its {@link Selection}, which this owns and wipes
 * on {@link #close()}. No component is an array, so the record's own equality and {@code toString}
 * are safe: {@link Selection} compares its key in constant time and never prints it, and {@link
 * SigInput} prints only its length.
 *
 * @param header the authenticated header
 * @param cipher the header's data cipher, enabled by policy
 * @param selection the slot that opened it, with the data key
 * @param provenance the writer, verified once the signature (if any) is
 * @param signature the signature still to verify over the body; empty when unsigned
 */
record Unwrapped(
    Header header,
    CheckedCipher cipher,
    Selection selection,
    Provenance provenance,
    Optional<PendingSignature> signature)
    implements AutoCloseable {

  /**
   * A signature whose header checks have passed, to verify over the body.
   *
   * @param signer the trusted signer the section names, with the configured scheme
   * @param section the header's signature section
   * @param input the signature input, to be completed with the body hash
   */
  record PendingSignature(TrustedSigner signer, SignatureSection.Present section, SigInput input) {}

  /** The configured key whose slot opened the envelope. */
  KeyConfig openedWith() {
    return selection.key();
  }

  /** The key version the backend reported on recovery. */
  Optional<String> keyVersion() {
    return selection.keyVersion();
  }

  @Override
  public void close() {
    selection.close();
  }
}
