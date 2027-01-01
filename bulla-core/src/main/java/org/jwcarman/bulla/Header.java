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
import java.io.UncheckedIOException;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.internal.ErrorAccess;
import org.jwcarman.bulla.internal.header.Containers;
import org.jwcarman.bulla.internal.header.Form;
import org.jwcarman.bulla.internal.header.Parsed;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.internal.header.TextForm;

/**
 * An envelope's header: the key slots, the data section and the header MAC. It is the part of an
 * envelope that says how the value is protected, and it can be stored apart from the {@link Body}.
 *
 * <p>Read one from {@link Envelope#header()}, or rebuild a stored one with {@link #fromBytes},
 * {@link #fromText} or {@link #fromStream}:
 *
 * <pre>{@code
 * Header header = Header.fromText(row.header());
 * boolean oldCipher = header.cipher().equals("AES-256-GCM-SHA256");
 * List<String> kids = header.slots().stream().map(Header.Slot::kid).toList();
 * String stored = header.text();   // "bulla1...", for a text column
 * }</pre>
 *
 * <p><b>Everything it says is a claim until the envelope is opened.</b> The header is only
 * authenticated when the envelope is opened (its MAC needs the data key), so anyone who can edit
 * stored envelopes can make it say anything. Never make a security decision from it: not whether to
 * trust, open, skip or delete a record. Use it for inventory and planning, such as finding the
 * envelopes that still have a slot for a key you want to retire or that use a cipher you want to
 * move away from, and let {@code refresh} and {@code open} (which use authenticated values) do the
 * work.
 *
 * <p>Every string here is <b>attacker-chosen</b> and may hold line breaks, terminal escapes, NULs
 * or bidirectional overrides: escape it before logging or displaying it. {@link #toString()} (and
 * that of {@link Slot}, {@link Field} and {@link Signer}) does this for you, writing each
 * whitespace, control, format, separator, surrogate, unassigned or private-use code point as {@code
 * \}{@code uXXXX} ({@code \}{@code u{XXXXX}} beyond the BMP) and doubling backslashes; the
 * accessors return the raw values.
 *
 * <p>Names that this deployment doesn't know (a cipher, key algorithm or signature algorithm from a
 * newer version or another team) are shown as they are. Slot contents (wrapped keys, KMS
 * ciphertexts, ML-KEM encapsulations) and the sealed signature are not exposed: only their names
 * and byte lengths are, and those are as unauthenticated as the rest.
 *
 * <p>A header copies its bytes in and out, is equal to another header with the same bytes, and
 * never prints them.
 */
public final class Header {

  private final byte[] headerBytes;
  private final byte[] dataSection;
  private final int headerVersion;
  private final int dataVersion;
  private final String cipher;
  private final int frameSize;
  private final List<Slot> slots;
  private final Optional<Signer> signer;
  private final boolean followedByBody;

  private Header(Parsed parsed, boolean followedByBody) {
    var header = parsed.header();
    this.headerBytes = parsed.headerBytes();
    this.dataSection = header.data().encode();
    this.headerVersion = header.headerVersion();
    this.dataVersion = header.data().dataVersion();
    this.cipher = header.data().enc();
    this.frameSize = header.data().frameSize();
    this.slots =
        header.slots().stream()
            .map(slot ->
                new Slot(
                    slot.alg(),
                    slot.kid(),
                    slot.keyVersion(),
                    slot.fields().stream()
                        .map(field -> new Field(field.name(), field.value().length))
                        .toList(),
                    slot.ek().length))
            .toList();
    this.signer =
        header.signature() instanceof SignatureSection.Present present
            ? Optional.of(new Signer(present.sid(), present.sigAlg(), present.encSigLength()))
            : Optional.empty();
    this.followedByBody = followedByBody;
  }

  /**
   * Rebuilds a stored header from its text form, decoding strictly: the text must be exactly what
   * {@link #text()} produces for some bytes, so padding, whitespace, other alphabets and non-zero
   * trailing bits are refused.
   *
   * <pre>{@code
   * Header header = Header.fromText(row.header());
   * }</pre>
   *
   * @param text the text form
   * @return the header
   * @throws RefusedException if the text is not the canonical text form of a well-formed header;
   *     the message says so when it is a body or a whole envelope instead
   * @throws NullPointerException if {@code text} is null
   */
  public static Header fromText(String text) {
    Objects.requireNonNull(text, "text");
    return of(TextForm.decode(text));
  }

  /**
   * Rebuilds a stored header from its bytes, copying them.
   *
   * <pre>{@code
   * Header header = Header.fromBytes(row.getBytes("header"));
   * }</pre>
   *
   * @param bytes the header bytes, as {@link #bytes()} returns them
   * @return the header
   * @throws RefusedException if the bytes are not a well-formed header; the message says so when
   *     they are a body or a whole envelope instead
   * @throws NullPointerException if {@code bytes} is null
   */
  public static Header fromBytes(byte[] bytes) {
    Objects.requireNonNull(bytes, "bytes");
    return of(bytes);
  }

  /**
   * Reads a header off a stream without any key, and never reads past it. The stream is either a
   * whole envelope, which is left positioned at its body, or holds only a stored header. It is not
   * closed. At most 512 KiB are read, the largest header the format allows.
   *
   * <pre>{@code
   * try (InputStream in = Files.newInputStream(path)) {
   *   Header header = Header.fromStream(in);
   *   boolean needsRewrap = header.slots().stream().anyMatch(s -> s.kid().equals("old-key"));
   * }
   * }</pre>
   *
   * @param in the stream to read the header from
   * @return the header
   * @throws RefusedException if the stream does not start with a well-formed header, or starts with
   *     a body
   * @throws IOException if reading the stream fails
   * @throws NullPointerException if {@code in} is null
   */
  public static Header fromStream(InputStream in) throws IOException {
    Objects.requireNonNull(in, "in");
    Parsed parsed;
    try {
      parsed = Containers.parseHeaderPrefix(in, false);
    } catch (UncheckedIOException e) {
      throw e.getCause();
    }
    requireHeader(parsed.form());
    return new Header(parsed, parsed.form() == Form.ATTACHED);
  }

  /** The header of an already parsed envelope or stored header. */
  static Header from(Parsed parsed) {
    return new Header(parsed, false);
  }

  private static Header of(byte[] bytes) {
    Parsed parsed = Containers.parse(bytes);
    if (parsed.form() == Form.ATTACHED) {
      throw ErrorAccess.refused(
          "this is a whole envelope, not a header: use Envelope.fromBytes or Envelope.fromText,"
              + " or Envelope.header() to get its header");
    }
    requireHeader(parsed.form());
    return new Header(parsed, false);
  }

  private static void requireHeader(Form form) {
    if (form == Form.DETACHED_BODY) {
      throw ErrorAccess.refused(
          "this is a body, not a header: use Body.fromBytes or Body.fromText for it");
    }
  }

  /**
   * Returns the text form: {@code "bulla1."} followed by unpadded base64url of {@link #bytes()}.
   *
   * <pre>{@code
   * statement.setString(1, envelope.header().text());
   * }</pre>
   *
   * @return the text form
   */
  public String text() {
    return TextForm.encode(bytes());
  }

  /**
   * Returns a copy of the stored form of the header, the one {@link #fromBytes} takes.
   *
   * <pre>{@code
   * statement.setBytes(1, envelope.header().bytes());
   * }</pre>
   *
   * @return a new array
   */
  public byte[] bytes() {
    return Containers.detachedHeader(headerBytes);
  }

  /**
   * Returns the header as the envelope's own bytes hold it, without the stored form's prefix.
   *
   * @return a new array
   */
  byte[] headerBytes() {
    return headerBytes.clone();
  }

  /**
   * Whether this header was read off a whole-envelope stream by {@link #fromStream}, so that the
   * stream continues with the raw body rather than a stored {@link Body}. Not part of equality.
   */
  boolean followedByBody() {
    return followedByBody;
  }

  /**
   * Returns the header layout version.
   *
   * @return the header version
   */
  public int headerVersion() {
    return headerVersion;
  }

  /**
   * Returns the data format version.
   *
   * @return the data version
   */
  public int dataVersion() {
    return dataVersion;
  }

  /**
   * Returns the data cipher id, for example {@code AES-256-GCM-SHA256}.
   *
   * @return the cipher id
   */
  public String cipher() {
    return cipher;
  }

  /**
   * Returns the plaintext bytes per body frame.
   *
   * @return the frame size
   */
  public int frameSize() {
    return frameSize;
  }

  /**
   * Returns the data section: the bytes that say how the body is encrypted, exactly as the header
   * holds them. They are the data version, the cipher, the frame size, the nonce prefix and the key
   * commitment, as the format specification lays them out.
   *
   * <p>Use it when your application signs or MACs a body it stores apart from its header. Cover
   * these bytes, the body's bytes and your own identity for the record (such as its table and id),
   * each with its length in front:
   *
   * <pre>{@code
   * byte[] recordId = "invoices/42".getBytes(StandardCharsets.UTF_8);
   * for (byte[] part : List.of(recordId, header.dataSection(), body.bytes())) {
   *   mac.update(ByteBuffer.allocate(4).putInt(part.length).array());
   *   mac.update(part);
   * }
   * }</pre>
   *
   * <p>It stays the same when the value is rewrapped or its header is refreshed, so such a
   * signature stays valid while keys rotate. It changes only when the value is encrypted again,
   * which changes the body too.
   *
   * <p>Cover both parts: whoever seals a value can make one body open as different plaintexts under
   * different headers, so a signature over the body alone doesn't fix the plaintext, and one over
   * the data section alone says nothing about the body. Like the rest of the header, it is a claim
   * until the envelope is opened. It holds nothing secret.
   *
   * @return a new array
   */
  public byte[] dataSection() {
    return dataSection.clone();
  }

  /**
   * Returns the key slots in header order; the first is the primary.
   *
   * @return an unmodifiable list
   */
  public List<Slot> slots() {
    return slots;
  }

  /**
   * Returns the writer signature's signer, if the header names one.
   *
   * @return the signer, or empty for an unsigned envelope
   */
  public Optional<Signer> signer() {
    return signer;
  }

  /**
   * Returns whether the header says the envelope carries a writer signature. A claim, like
   * everything here: only opening verifies it.
   *
   * @return true if {@link #signer()} is present
   */
  public boolean signed() {
    return signer.isPresent();
  }

  /**
   * Returns the signer id the header names, if it names one.
   *
   * @return the signer id, or empty for an unsigned envelope
   */
  public Optional<String> sid() {
    return signer.map(Signer::sid);
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof Header that && Arrays.equals(headerBytes, that.headerBytes);
  }

  @Override
  public int hashCode() {
    return Arrays.hashCode(headerBytes);
  }

  /** Prints the cipher (escaped), the slot count and whether it is signed; never the bytes. */
  @Override
  public String toString() {
    return "Header[cipher="
        + Identifiers.escape(cipher)
        + ", slots="
        + slots.size()
        + ", signed="
        + signed()
        + "]";
  }

  /**
   * One key slot as the header names it. Unauthenticated, like the rest of the header.
   *
   * @param alg the key wrapper algorithm id, for example {@code AWS-KMS-AES-256-GCM-SHA256}
   * @param kid the key id the slot was wrapped for
   * @param keyVersion the header's claimed key version, if it claims one
   * @param fields the names and byte lengths of the slot's fields (such as a KMS ciphertext or an
   *     ML-KEM encapsulation), in header order; never their values
   * @param wrappedKeyLength the byte length of the wrapped data key
   */
  public record Slot(
      String alg,
      String kid,
      Optional<String> keyVersion,
      List<Field> fields,
      int wrappedKeyLength) {

    /** Rejects nulls and copies the fields. */
    public Slot {
      Objects.requireNonNull(alg, "alg");
      Objects.requireNonNull(kid, "kid");
      Objects.requireNonNull(keyVersion, "keyVersion");
      fields = List.copyOf(Objects.requireNonNull(fields, "fields"));
    }

    /** Returns the slot with every string escaped, as {@link Header#toString()} describes. */
    @Override
    public String toString() {
      return "Slot[alg="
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
   * Unauthenticated, like the rest of the header.
   *
   * @param name the field name, for example {@code kmsCiphertext}
   * @param length the byte length of the value
   */
  public record Field(String name, int length) {

    /** Rejects a null name. */
    public Field {
      Objects.requireNonNull(name, "name");
    }

    /** Returns the field with its name escaped, as {@link Header#toString()} describes. */
    @Override
    public String toString() {
      return "Field[name=" + Identifiers.escape(name) + ", length=" + length + "]";
    }
  }

  /**
   * The writer signature's signer as the header names it. Unauthenticated: only opening verifies
   * the signature.
   *
   * @param sid the signer id
   * @param sigAlg the signature algorithm id, for example {@code ML-DSA-65}
   * @param encSigLength the byte length of the sealed signature at the end of the body
   */
  public record Signer(String sid, String sigAlg, int encSigLength) {

    /** Rejects nulls. */
    public Signer {
      Objects.requireNonNull(sid, "sid");
      Objects.requireNonNull(sigAlg, "sigAlg");
    }

    /** Returns the signer with every string escaped, as {@link Header#toString()} describes. */
    @Override
    public String toString() {
      return "Signer[sid="
          + Identifiers.escape(sid)
          + ", sigAlg="
          + Identifiers.escape(sigAlg)
          + ", encSigLength="
          + encSigLength
          + "]";
    }
  }
}
