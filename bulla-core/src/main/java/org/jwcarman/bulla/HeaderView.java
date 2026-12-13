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

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * What an envelope's header says about how it is protected, read without any key by {@link
 * Envelope#header(byte[])}.
 *
 * <p><b>Everything here is unauthenticated.</b> The header is only authenticated when the envelope
 * is opened (its MAC needs the data key), so anyone who can edit stored envelopes can make this
 * view say anything. Never make a security decision from it: not whether to trust, open, skip or
 * delete a record. Use it for inventory and planning, such as finding the envelopes that still have
 * a slot for a key you want to retire or that use a cipher you want to move away from, and let
 * {@code rewrap}, {@code reencrypt} and {@code open} (which use authenticated values) do the work.
 *
 * <p>Names that this deployment doesn't know (a cipher, key algorithm or signature algorithm from a
 * newer version or another team) are shown as they are. Slot contents (wrapped keys, KMS
 * ciphertexts, ML-KEM encapsulations) are not part of the view.
 *
 * @param headerVersion the header layout version
 * @param dataVersion the data format version
 * @param cipher the data cipher id, for example {@code AES-256-GCM}
 * @param frameSize the plaintext bytes per body frame
 * @param slots the key slots in header order; the first is the primary
 * @param signer the writer signature's signer, if the envelope is signed
 */
public record HeaderView(
    int headerVersion,
    int dataVersion,
    String cipher,
    int frameSize,
    List<SlotView> slots,
    Optional<SignerView> signer) {

  /** Rejects nulls and copies the slots. */
  public HeaderView {
    Objects.requireNonNull(cipher, "cipher");
    slots = List.copyOf(Objects.requireNonNull(slots, "slots"));
    Objects.requireNonNull(signer, "signer");
  }

  /**
   * One key slot as the header names it. Unauthenticated, like the rest of the view.
   *
   * @param alg the key wrapper algorithm id, for example {@code AWS-KMS}
   * @param kid the key id the slot was wrapped for
   * @param keyVersion the key version the backend reported when wrapping, if it reported one
   */
  public record SlotView(String alg, String kid, Optional<String> keyVersion) {

    /** Rejects nulls. */
    public SlotView {
      Objects.requireNonNull(alg, "alg");
      Objects.requireNonNull(kid, "kid");
      Objects.requireNonNull(keyVersion, "keyVersion");
    }
  }

  /**
   * The writer signature's signer as the header names it. Unauthenticated: only opening verifies
   * the signature.
   *
   * @param sid the signer id
   * @param sigAlg the signature algorithm id, for example {@code ML-DSA-65}
   */
  public record SignerView(String sid, String sigAlg) {

    /** Rejects nulls. */
    public SignerView {
      Objects.requireNonNull(sid, "sid");
      Objects.requireNonNull(sigAlg, "sigAlg");
    }
  }
}
