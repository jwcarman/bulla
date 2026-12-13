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
import java.util.Optional;
import org.jwcarman.bulla.HeaderView.FieldView;
import org.jwcarman.bulla.HeaderView.SignerView;
import org.jwcarman.bulla.HeaderView.SlotView;
import org.jwcarman.bulla.internal.header.Containers;
import org.jwcarman.bulla.internal.header.Form;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.Parsed;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.internal.header.TextForm;

/** Key-less helpers for envelope bytes. */
public final class Envelope {

  private Envelope() {}

  /**
   * Returns the text form of any container (attached envelope, detached header or detached body):
   * {@code "bulla1."} followed by unpadded base64url, for channels that carry only text.
   *
   * @param container the container bytes
   * @return the text form
   */
  public static String toText(byte[] container) {
    Objects.requireNonNull(container, "container");
    return TextForm.encode(container);
  }

  /**
   * Decodes the text form strictly: the text must be exactly what {@link #toText} produces for some
   * bytes, so padding, whitespace, other alphabets and non-zero trailing bits are refused. The
   * bytes are not otherwise checked until they are opened.
   *
   * @param text the text form
   * @return the container bytes
   * @throws EnvelopeOpenException if the text is not a canonical text form
   */
  public static byte[] fromText(String text) {
    Objects.requireNonNull(text, "text");
    return TextForm.decode(text);
  }

  /**
   * Reads an envelope's header without any key, for inventory: which cipher, keys, key versions and
   * signer the header names.
   *
   * <p><b>The result is unauthenticated.</b> Nothing can be checked without the data key, so anyone
   * who can edit stored envelopes can make it say anything. Never make a security decision from it;
   * see {@link HeaderView}. The header is parsed structurally only: names this deployment doesn't
   * know are shown, not refused, and no configuration or key service is consulted. Only the header
   * is read; an attached body is not examined. For the text form, decode it with {@link #fromText}
   * first.
   *
   * @param envelopeOrDetachedHeader an attached envelope or a detached header
   * @return the header's unauthenticated view
   * @throws EnvelopeOpenException if the bytes are not a well-formed attached envelope or detached
   *     header (a detached body has no header), with the usual single message
   * @throws NullPointerException if {@code envelopeOrDetachedHeader} is null
   */
  public static HeaderView header(byte[] envelopeOrDetachedHeader) {
    Objects.requireNonNull(envelopeOrDetachedHeader, "envelopeOrDetachedHeader");
    Parsed parsed = Containers.parse(envelopeOrDetachedHeader);
    if (parsed.form() == Form.DETACHED_BODY) {
      throw new EnvelopeOpenException();
    }
    return view(parsed.header());
  }

  private static HeaderView view(Header header) {
    var slots =
        header.slots().stream()
            .map(slot ->
                new SlotView(
                    slot.alg(),
                    slot.kid(),
                    slot.keyVersion(),
                    slot.fields().stream()
                        .map(field -> new FieldView(field.name(), field.value().length))
                        .toList(),
                    slot.ek().length))
            .toList();
    Optional<SignerView> signer =
        header.signature()
                instanceof SignatureSection.Present(var sigAlg, var sid, _, var encSigLength)
            ? Optional.of(new SignerView(sid, sigAlg, encSigLength))
            : Optional.empty();
    return new HeaderView(
        header.headerVersion(),
        header.data().dataVersion(),
        header.data().enc(),
        header.data().frameSize(),
        slots,
        signer);
  }
}
