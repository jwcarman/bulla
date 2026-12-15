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
 * Envelope#header()} and {@link DetachedHeader#header()}.
 *
 * <p><b>Everything here is unauthenticated.</b> The header is only authenticated when the envelope
 * is opened (its MAC needs the data key), so anyone who can edit stored envelopes can make this
 * view say anything. Never make a security decision from it: not whether to trust, open, skip or
 * delete a record. Use it for inventory and planning, such as finding the envelopes that still have
 * a slot for a key you want to retire or that use a cipher you want to move away from, and let
 * {@code rewrap}, {@code reencrypt} and {@code open} (which use authenticated values) do the work.
 *
 * <p>Every string here is <b>attacker-chosen</b> and may hold line breaks, terminal escapes, NULs
 * or bidirectional overrides: escape it before logging or displaying it. {@link #toString()} (and
 * that of {@link SlotView}, {@link FieldView} and {@link SignerView}) does this for you, writing
 * each whitespace, control, format, separator, surrogate, unassigned or private-use code point as
 * {@code \}{@code uXXXX} ({@code \}{@code u{XXXXX}} beyond the BMP) and doubling backslashes; the
 * accessors return the raw values.
 *
 * <p>Names that this deployment doesn't know (a cipher, key algorithm or signature algorithm from a
 * newer version or another team) are shown as they are. Slot contents (wrapped keys, KMS
 * ciphertexts, ML-KEM encapsulations) and the encrypted signature are not part of the view: only
 * their names and byte lengths are, and those are as unauthenticated as the rest.
 *
 * @param headerVersion the header layout version
 * @param dataVersion the data format version
 * @param cipher the data cipher id, for example {@code AES-256-GCM-SHA256}
 * @param frameSize the plaintext bytes per body frame
 * @param slots the key slots in header order; the first is the primary
 * @param signer the writer signature's signer, if the header names one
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

  /** Returns the view with every string escaped as described above. */
  @Override
  public String toString() {
    return "HeaderView[headerVersion="
        + headerVersion
        + ", dataVersion="
        + dataVersion
        + ", cipher="
        + Identifiers.escape(cipher)
        + ", frameSize="
        + frameSize
        + ", slots="
        + slots
        + ", signer="
        + signer
        + "]";
  }

  /**
   * One key slot as the header names it. Unauthenticated, like the rest of the view.
   *
   * @param alg the key wrapper algorithm id, for example {@code AWS-KMS-AES-256-GCM-SHA256}
   * @param kid the key id the slot was wrapped for
   * @param keyVersion the header's claimed key version, if it claims one
   * @param fields the names and byte lengths of the slot's fields (such as a KMS ciphertext or an
   *     ML-KEM encapsulation), in header order; never their values
   * @param wrappedKeyLength the byte length of the wrapped data key
   */
  public record SlotView(
      String alg,
      String kid,
      Optional<String> keyVersion,
      List<FieldView> fields,
      int wrappedKeyLength) {

    /** Rejects nulls and copies the fields. */
    public SlotView {
      Objects.requireNonNull(alg, "alg");
      Objects.requireNonNull(kid, "kid");
      Objects.requireNonNull(keyVersion, "keyVersion");
      fields = List.copyOf(Objects.requireNonNull(fields, "fields"));
    }

    /** Returns the slot with every string escaped, as {@link HeaderView#toString()} describes. */
    @Override
    public String toString() {
      return "SlotView[alg="
          + Identifiers.escape(alg)
          + ", kid="
          + Identifiers.escape(kid)
          + ", keyVersion="
          + keyVersion.map(Identifiers::escape)
          + ", fields="
          + fields
          + ", wrappedKeyLength="
          + wrappedKeyLength
          + "]";
    }
  }

  /**
   * A slot field's name and the byte length of its value, as the header states them.
   * Unauthenticated, like the rest of the view.
   *
   * @param name the field name, for example {@code kmsCiphertext}
   * @param length the byte length of the value
   */
  public record FieldView(String name, int length) {

    /** Rejects a null name. */
    public FieldView {
      Objects.requireNonNull(name, "name");
    }

    /** Returns the field with its name escaped, as {@link HeaderView#toString()} describes. */
    @Override
    public String toString() {
      return "FieldView[name=" + Identifiers.escape(name) + ", length=" + length + "]";
    }
  }

  /**
   * The writer signature's signer as the header names it. Unauthenticated: only opening verifies
   * the signature.
   *
   * @param sid the signer id
   * @param sigAlg the signature algorithm id, for example {@code ML-DSA-65}
   * @param encSigLength the byte length of the encrypted signature in the trailer
   */
  public record SignerView(String sid, String sigAlg, int encSigLength) {

    /** Rejects nulls. */
    public SignerView {
      Objects.requireNonNull(sid, "sid");
      Objects.requireNonNull(sigAlg, "sigAlg");
    }

    /** Returns the signer with every string escaped, as {@link HeaderView#toString()} describes. */
    @Override
    public String toString() {
      return "SignerView[sid="
          + Identifiers.escape(sid)
          + ", sigAlg="
          + Identifiers.escape(sigAlg)
          + ", encSigLength="
          + encSigLength
          + "]";
    }
  }
}
