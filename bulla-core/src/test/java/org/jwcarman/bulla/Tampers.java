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

import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.internal.crypto.DataKeys;
import org.jwcarman.bulla.internal.crypto.JcaHash;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.frame.FrameSealer;
import org.jwcarman.bulla.internal.header.Containers;
import org.jwcarman.bulla.internal.header.DataSection;
import org.jwcarman.bulla.internal.header.Field;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.internal.header.Slot;
import org.jwcarman.bulla.internal.header.TextForm;
import org.jwcarman.bulla.internal.keylayer.HeaderMac;
import org.jwcarman.bulla.internal.keylayer.SlotCrypto;
import org.jwcarman.bulla.internal.wrappers.LocalHkdfKeyWrapper;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.Kwk;

/**
 * Builds one {@code fail} vector per tamper class of spec section 14 from the open vectors. Most
 * classes are an attacker's edit that keeps the stored MAC; the rest act as a reader who knows the
 * LOCAL key, recompute every MAC and tag, and so can only be caught by the specific check that the
 * class names.
 */
final class Tampers {

  private static final int HEADER_VERSION = 1;
  private static final int MAC_LENGTH = 32;
  private static final int EK_LENGTH = 48;
  private static final int TAG_BITS = 128;
  private static final int TAG_LENGTH = 16;
  private static final int FRAME_SIZE_WITH_TAG = VectorCatalog.FRAME_SIZE + TAG_LENGTH;
  private static final int CONTAINER_PREFIX = 10;
  private static final int BODY_VERSION_OFFSET = 4;
  private static final String SALT = "salt";
  private static final int FRODO_KEM_1344_CIPHERTEXT = 21_696;
  private static final String BASE64URL =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  private static final String REPRODUCTION_FIELDS =
      "dek|nonce-prefix|sig-salt|sig-rnd|salt\\.\\d+|kem-m\\.\\d+";

  /**
   * The first check that refuses each vector in the Java implementation (informational; another
   * decoder may refuse at another stage).
   */
  private static final Map<String, String> FAILS_AT = failsAt();

  private final Map<String, VectorFile> open;
  private final VectorFile unsigned;
  private final VectorFile signed;
  private final VectorFile detached;
  private final VectorFile twoSlot;

  Tampers(List<VectorFile> openVectors) {
    this.open =
        openVectors.stream().collect(Collectors.toMap(VectorFile::name, Function.identity()));
    this.unsigned = open.get("aes256gcm-local-unsigned-attached");
    this.signed = open.get("aes256gcm-local-signed-attached");
    this.detached = open.get("aes256gcm-local-unsigned-detached");
    this.twoSlot = open.get("two-slot-local-mlkem768");
  }

  List<VectorFile> all() {
    var all = new ArrayList<VectorFile>();
    all.addAll(headerBytes());
    all.addAll(frames());
    all.addAll(containers());
    all.addAll(configuration());
    all.addAll(signatures());
    all.addAll(trailers());
    all.addAll(slots());
    all.addAll(forgedSlots());
    return all;
  }

  /**
   * Open vectors at a format limit, forged by a reader who knows the LOCAL key: the codec's own
   * encoder is not used, so the vector pins what every decoder must accept.
   */
  List<VectorFile> limits() {
    byte[] envelope = envelope(unsigned);
    Header h = Envelopes.header(envelope);
    byte[] salt = h.slots().getFirst().fields().getFirst().value();
    var forger = new Forger(unsigned);
    List<Field> saltField = List.of(new Field(SALT, salt));
    List<Field> large = List.of(new Field("kemct", filled(FRODO_KEM_1344_CIPHERTEXT, 0x5a)));
    return List.of(
        opens(
            unsigned,
            "limit-large-field",
            "A second slot, for a kid not configured here, whose one field is 21696 bytes (a"
                + " FrodoKEM-1344 ciphertext), beside the configured slot, with a valid header"
                + " MAC: a field value may be up to 65535 bytes, so it opens.",
            forger.forgeSlots(
                envelope,
                h.data(),
                List.of(forger.draft("local-kid", saltField), forger.draft("extra-1", large)),
                Envelopes.body(envelope))));
  }

  // ---------------------------------------------------------------- header bytes (MAC kept)

  private List<VectorFile> headerBytes() {
    byte[] envelope = envelope(unsigned);
    byte[] signedEnvelope = envelope(signed);
    byte[] twoSlotEnvelope = envelope(twoSlot);
    Slot kemSlot = Envelopes.header(twoSlotEnvelope).slots().get(1);
    byte[] kemct = kemSlot.fields().getFirst().value();
    kemct[0] ^= 1;
    return List.of(
        attached(
            unsigned,
            "tamper-header-frame-size",
            "frameSize changed from 4096 to 4097 (still in range); the slot unwrap fails.",
            Envelopes.flip(envelope, Envelopes.noncePrefixOffset(envelope) - 1)),
        attached(
            unsigned,
            "tamper-header-nonce-prefix",
            "One bit of noncePrefix flipped; the slot unwrap fails.",
            Envelopes.tamperedNonce(envelope)),
        attached(
            twoSlot,
            "tamper-header-kid",
            "The second slot's kid edited; the first slot unwraps and the header MAC fails.",
            Envelopes.withSlots(
                twoSlotEnvelope,
                slots ->
                    Envelopes.replace(
                        slots,
                        1,
                        new Slot(
                            kemSlot.alg(),
                            "kem768-kie",
                            kemSlot.keyVersion(),
                            kemSlot.fields(),
                            kemSlot.ek())))),
        attached(
            twoSlot,
            "tamper-header-field",
            "One bit of the second slot's kemct field flipped; the header MAC fails.",
            Envelopes.withSlots(
                twoSlotEnvelope,
                slots ->
                    Envelopes.replace(
                        slots,
                        1,
                        Envelopes.withFields(kemSlot, List.of(new Field("kemct", kemct)))))),
        attached(
            signed,
            "tamper-header-present",
            "The signature section's present byte changed from 1 to 0; the header no longer"
                + " parses.",
            Envelopes.flip(signedEnvelope, presentOffset(signedEnvelope))));
  }

  /** The offset of the {@code present} byte: the last byte before the signature section. */
  private static int presentOffset(byte[] envelope) {
    Header h = Envelopes.header(envelope);
    Header unsignedHeader =
        new Header(
            h.headerVersion(), h.data(), h.slots(), new SignatureSection.Absent(), h.hdrMac());
    return CONTAINER_PREFIX + unsignedHeader.bytesBeforeMac().length - 1;
  }

  // ---------------------------------------------------------------- frames (MAC kept)

  private List<VectorFile> frames() {
    byte[] envelope = envelope(unsigned);
    int bodyOffset = Containers.parse(envelope).bodyOffset();
    byte[] head = Arrays.copyOf(envelope, bodyOffset);
    byte[] body = Envelopes.body(envelope);
    byte[] f0 = Arrays.copyOf(body, FRAME_SIZE_WITH_TAG);
    byte[] f1 = Arrays.copyOfRange(body, FRAME_SIZE_WITH_TAG, body.length);
    return List.of(
        attached(unsigned, "tamper-frame-reorder", "Frames 0 and 1 swapped.", concat(head, f1, f0)),
        attached(unsigned, "tamper-frame-drop", "Frame 0 dropped.", concat(head, f1)),
        attached(
            unsigned, "tamper-frame-duplicate", "Frame 0 duplicated.", concat(head, f0, f0, f1)),
        attached(
            unsigned,
            "tamper-frame-truncate",
            "The final frame removed: the body ends after a full non-final frame.",
            concat(head, f0)),
        attached(
            unsigned,
            "tamper-frame-bit-flip",
            "One bit of frame 1's ciphertext flipped.",
            concat(head, f0, Envelopes.flip(f1, 0))),
        attached(
            unsigned,
            "tamper-frame-trailing-bytes",
            "One byte appended after the final frame.",
            concat(head, f0, f1, new byte[1])),
        attached(unsigned, "tamper-frame-zero-frames", "The body is empty.", head),
        attached(
            unsigned,
            "tamper-frame-short-tail",
            "The final frame cut to 10 bytes, shorter than a tag.",
            concat(head, f0, Arrays.copyOf(f1, 10))),
        emptyFinalFrame());
  }

  /**
   * A reader re-frames 8192 bytes as two non-final full frames and an empty final frame 2: every
   * tag is valid, but only frame 0 may be an empty final frame.
   */
  private VectorFile emptyFinalFrame() {
    VectorFile base = open.get("exact-multiple-of-frame-size");
    byte[] envelope = envelope(base);
    int bodyOffset = Containers.parse(envelope).bodyOffset();
    return attached(
        base,
        "tamper-frame-empty-final-after-frame-0",
        "Re-framed with valid tags as two full non-final frames and an empty final frame 2.",
        concat(Arrays.copyOf(envelope, bodyOffset), reframe(base, true)));
  }

  /**
   * Re-seals the two full frames of {@code base}'s 8192-byte plaintext under its DEK, as a reader
   * can: frame 1 final, or (with {@code emptyFinal}) frame 1 non-final followed by an empty final
   * frame 2.
   */
  static byte[] reframe(VectorFile base, boolean emptyFinal) {
    byte[] envelope = envelope(base);
    byte[] plaintext = base.hex("plaintext");
    DataSection data = Envelopes.header(envelope).data();
    byte[] prefix = data.noncePrefix();
    byte[] aad =
        FrameSealer.dataAAD(
            data.dataVersion(), data.enc(), data.frameSize(), prefix, data.commit());
    int size = data.frameSize();
    try (DataKeys keys =
        DataKeys.derive(
            Envelopes.dek(envelope, Vectors.keys(base).getFirst()),
            JcaHash.SHA_256,
            data.enc(),
            32)) {
      byte[] key = keys.encKey();
      byte[] frame0 = gcm(key, prefix, 0, false, Arrays.copyOf(plaintext, size), aad);
      byte[] frame1 =
          gcm(key, prefix, 1, !emptyFinal, Arrays.copyOfRange(plaintext, size, 2 * size), aad);
      return emptyFinal
          ? concat(frame0, frame1, gcm(key, prefix, 2, true, new byte[0], aad))
          : concat(frame0, frame1);
    }
  }

  /** AES-256-GCM-SHA256 frame {@code index} per spec section 6.5. */
  private static byte[] gcm(
      byte[] key, byte[] prefix, long index, boolean last, byte[] plaintext, byte[] aad) {
    byte[] nonce = new ByteWriter().raw(prefix).u32(index).u8(last ? 1 : 0).toByteArray();
    try {
      Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(
          Cipher.ENCRYPT_MODE,
          new SecretKeySpec(key, "AES"),
          new GCMParameterSpec(TAG_BITS, nonce));
      cipher.updateAAD(aad);
      return cipher.doFinal(plaintext);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  // ---------------------------------------------------------------- containers and context

  private List<VectorFile> containers() {
    byte[] body = detached.hex("body");
    body[BODY_VERSION_OFFSET] = 2;
    byte[] donorBody = donor(detached, "aes256gcm-local-unsigned-detached-donor").hex("body");
    VectorFile padding =
        fail(
            unsigned,
            "tamper-text-form-padding",
            "The canonical text form with a '=' padding character appended.");
    padding.remove("envelope").put("text", TextForm.encode(envelope(unsigned)) + "=");
    VectorFile trailingBits =
        fail(
            signed,
            "tamper-text-form-trailing-bits",
            "The text form of an envelope whose length is not a multiple of 3, with the lowest"
                + " (padding) bit of its last character set; it decodes to the same bytes but is"
                + " not canonical.");
    trailingBits.remove("envelope").put("text", trailingBitText(envelope(signed)));
    return List.of(
        fail(unsigned, "tamper-wrong-context", "Opened with a context other than the sealed one.")
            .replaceHex("context", VectorCatalog.OTHER_CTX.encoded()),
        fail(
                detached,
                "tamper-detached-splice",
                "A detached header with the body of another envelope under the same key.")
            .replaceHex("body", donorBody),
        fail(
                detached,
                "tamper-detached-body-data-version",
                "The detached body's dataVersion byte changed from 1 to 2.")
            .replaceHex("body", body),
        padding,
        trailingBits);
  }

  /**
   * Sets the lowest bit of the last character, which for a length that is not a multiple of 3 is
   * always a padding bit.
   *
   * @throws IllegalStateException if the length is a multiple of 3: there are no padding bits
   */
  private static String trailingBitText(byte[] envelope) {
    if (envelope.length % 3 == 0) {
      throw new IllegalStateException("a length that is a multiple of 3 has no trailing bits");
    }
    String text = TextForm.encode(envelope);
    char last = text.charAt(text.length() - 1);
    char tweaked = BASE64URL.charAt(BASE64URL.indexOf(last) | 1);
    if (tweaked == last) {
      throw new IllegalStateException("the trailing bit is already set");
    }
    return text.substring(0, text.length() - 1) + tweaked;
  }

  // ---------------------------------------------------------------- configuration

  private List<VectorFile> configuration() {
    VectorFile forbiddenKey =
        fail(unsigned, "tamper-forbidden-key", "The envelope's key id is forbidden.")
            .replace("seal.keys", VectorCatalog.SPARE_KEY)
            .put("forbid.kids", "local-kid");
    VectorCatalog.putKey(forbiddenKey, 2, VectorCatalog.SPARE_KEY, "optional");
    VectorFile forbiddenAlg =
        fail(unsigned, "tamper-forbidden-alg", "The envelope's key algorithm is forbidden.")
            .replace("seal.keys", VectorCatalog.KEM_768_KEY)
            .put("forbid.algs", Vectors.LOCAL);
    VectorCatalog.putKey(forbiddenAlg, 2, VectorCatalog.KEM_768_KEY, "optional");
    VectorFile unsignedRequired =
        fail(
                unsigned,
                "tamper-unsigned-under-required",
                "An unsigned envelope opened by a key that requires signatures.")
            .replace("key.1.signatures", "required");
    VectorCatalog.putSigner(unsignedRequired, 1, "ML-DSA-65");
    unsignedRequired.put("seal.signer", VectorCatalog.SIGNER_NAME);
    return List.of(
        fail(
                unsigned,
                "tamper-unconfigured-kid",
                "The configured key has another kid; no slot names a configured key.")
            .replace("key.1.kid", "local-kid-2"),
        forbiddenKey,
        forbiddenAlg,
        fail(unsigned, "tamper-forbidden-cipher", "The envelope's data cipher is forbidden.")
            .replace("enc", VectorCatalog.CHACHA)
            .put("forbid.ciphers", VectorCatalog.AES),
        fail(signed, "tamper-forbidden-signer", "The envelope's signer is forbidden.")
            .replace("key.1.signatures", "optional")
            .remove("seal.signer")
            .put("forbid.sids", VectorCatalog.SIGNER_SID),
        unsignedRequired);
  }

  // ---------------------------------------------------------------- signatures

  private List<VectorFile> signatures() {
    byte[] signedEnvelope = envelope(signed);
    var present = (SignatureSection.Present) Envelopes.header(signedEnvelope).signature();
    byte[] donor = envelope(donor(signed, "aes256gcm-local-signed-attached-donor"));
    VectorFile added =
        attached(
            unsigned,
            "tamper-signature-added",
            "A signature section from another envelope added to an unsigned one, under an"
                + " optional key.",
            Envelopes.withSignature(envelope(unsigned), present));
    VectorCatalog.putSigner(added, 1, "ML-DSA-65");
    VectorFile otherDeployment =
        fail(
                new VectorCatalog.Spec("other-deployment-donor", "")
                    .deployment("other")
                    .signer("ML-DSA-65")
                    .seal(),
                "tamper-signature-other-deployment",
                "Sealed and signed in deployment 'other', opened in deployment 'test'; the"
                    + " header MAC verifies but the signature does not.")
            .replace("deployment", VectorCatalog.DEPLOYMENT);
    return List.of(
        optional(
            attached(
                signed,
                "tamper-signature-stripped",
                "The signature section removed (present = 0) under an optional key.",
                Envelopes.withSignature(signedEnvelope, new SignatureSection.Absent()))),
        added,
        optional(
            attached(
                signed,
                "tamper-signature-swapped",
                "The signature section replaced by another envelope's, under an optional key.",
                Envelopes.withSignature(signedEnvelope, Envelopes.header(donor).signature()))),
        otherDeployment,
        attached(
            signed,
            "tamper-edited-sig-alg",
            "sigAlg edited from ML-DSA-65 to ML-DSA-44.",
            Envelopes.withSignature(
                signedEnvelope,
                new SignatureSection.Present(
                    "ML-DSA-44", present.sid(), present.sigSalt(), present.encSigLength()))),
        attached(
            signed,
            "tamper-edited-sid",
            "sid edited from writer-sid to writer-sie.",
            Envelopes.withSignature(
                signedEnvelope,
                new SignatureSection.Present(
                    present.sigAlg(), "writer-sie", present.sigSalt(), present.encSigLength()))),
        editedToConfiguredSid(signedEnvelope, present),
        attached(
            signed,
            "tamper-enc-sig-length",
            "encSigLength one more than ML-DSA-65's fixed length (2 + maxSignatureLength + 16),"
                + " and one more trailer byte.",
            Envelopes.withTrailer(
                Envelopes.withSignature(
                    signedEnvelope,
                    new SignatureSection.Present(
                        present.sigAlg(),
                        present.sid(),
                        present.sigSalt(),
                        present.encSigLength() + 1)),
                concat(Envelopes.trailer(signedEnvelope), new byte[1]))));
  }

  // ---------------------------------------------------------------- the signature trailer

  /**
   * The trailer after the final frame: attacker edits, and forgeries by a reader who knows the
   * LOCAL key and so the data key.
   */
  private List<VectorFile> trailers() {
    byte[] envelope = envelope(signed);
    byte[] frames = Envelopes.frames(envelope);
    byte[] trailer = Envelopes.trailer(envelope);
    byte[] donor = envelope(donor(signed, "aes256gcm-local-signed-attached-donor"));
    KeyConfig key = Vectors.keys(signed).getFirst();
    byte[] sigPlain = Envelopes.sigPlain(envelope, key);
    byte[] tooLong = sigPlain.clone();
    tooLong[1] = (byte) (tooLong[1] + 1);
    byte[] shortened = sigPlain.clone();
    shortened[1] = (byte) (shortened[1] - 1);
    byte[] plaintext = signed.hex("plaintext");
    for (int i = 0; i < plaintext.length; i++) {
      plaintext[i] = (byte) (plaintext[i] ^ 0x5A);
    }
    return List.of(
        attached(
            signed,
            "tamper-trailer-swapped",
            "The trailer replaced by another envelope's, signed by the same signer.",
            Envelopes.withTrailer(envelope, Envelopes.trailer(donor))),
        attached(
            signed,
            "tamper-trailer-bit-flip",
            "One bit of the trailer (encSig) flipped.",
            Envelopes.withTrailer(envelope, Envelopes.flip(trailer, 0))),
        attached(
            signed,
            "tamper-trailer-dropped",
            "The trailer removed: the body ends with the final frame.",
            Envelopes.withBody(envelope, frames)),
        attached(
            signed,
            "tamper-trailer-truncate",
            "The trailer's last byte removed: the final frame then ends one byte early.",
            Envelopes.withTrailer(envelope, Arrays.copyOf(trailer, trailer.length - 1))),
        attached(
            signed,
            "tamper-trailer-extended",
            "One byte appended after the trailer: the final frame then takes its first byte.",
            Envelopes.withTrailer(envelope, concat(trailer, new byte[1]))),
        attached(
            signed,
            "tamper-trailer-sig-length-too-long",
            "Forged: sigLength one more than maxSignatureLength, under a valid trailer tag.",
            Envelopes.withSealedTrailer(envelope, key, tooLong)),
        attached(
            signed,
            "tamper-trailer-nonzero-padding",
            "Forged: sigLength one less than the signature, so its last byte is non-zero"
                + " padding, under a valid trailer tag.",
            Envelopes.withSealedTrailer(envelope, key, shortened)),
        attached(
            signed,
            "tamper-reader-new-body",
            "Forged: a reader re-seals another plaintext of the same length under the same data"
                + " key, keeping the writer's header and trailer: every frame is valid, the"
                + " signature is not.",
            BodyForgery.reFrame(envelope, key, plaintext)),
        attached(
            signed,
            "tamper-reader-tag-preserving",
            "Forged: the first two ciphertext blocks of frame 0 changed so that its GCM tag stays"
                + " valid (d and d * H): every frame authenticates, but the body hash, over the"
                + " whole ciphertext, differs.",
            BodyForgery.keepTags(envelope, key, false)));
  }

  /**
   * The sid edited to another configured signer of the same scheme: the signer allowlist passes, so
   * only the header MAC, which covers the sid, refuses it.
   */
  private VectorFile editedToConfiguredSid(
      byte[] signedEnvelope, SignatureSection.Present present) {
    VectorFile edited =
        attached(
            signed,
            "tamper-edited-sid-configured",
            "sid edited from writer-sid to other-sid, another configured ML-DSA-65 signer; the"
                + " header MAC fails.",
            Envelopes.withSignature(
                signedEnvelope,
                new SignatureSection.Present(
                    present.sigAlg(),
                    VectorCatalog.OTHER_SIGNER_SID,
                    present.sigSalt(),
                    present.encSigLength())));
    VectorCatalog.putSigner(
        edited, 2, "ML-DSA-65", VectorCatalog.OTHER_SIGNER_NAME, VectorCatalog.OTHER_SIGNER_SID);
    return edited;
  }

  private static VectorFile optional(VectorFile v) {
    return v.replace("key.1.signatures", "optional");
  }

  // ---------------------------------------------------------------- slots (MAC kept)

  private List<VectorFile> slots() {
    byte[] envelope = envelope(unsigned);
    Header h = Envelopes.header(envelope);
    Slot slot = h.slots().getFirst();
    byte[] twoSlotEnvelope = envelope(twoSlot);
    Slot donorSlot =
        Envelopes.header(envelope(donor(unsigned, "aes256gcm-local-unsigned-attached-donor")))
            .slots()
            .getFirst();
    return List.of(
        attached(
            unsigned,
            "tamper-edited-key-version",
            "The slot's keyVersion edited from absent to \"1\".",
            Envelopes.withSlots(
                envelope,
                slots ->
                    Envelopes.replace(
                        slots,
                        0,
                        new Slot(
                            slot.alg(), slot.kid(), Optional.of("1"), slot.fields(), slot.ek())))),
        attached(
            unsigned,
            "tamper-slot-added",
            "A slot for an unconfigured key appended; the header MAC fails.",
            Envelopes.withSlots(envelope, slots -> append(slots, garbageSlot("extra-kid")))),
        attached(
            twoSlot,
            "tamper-slot-removed",
            "The second slot removed; the first unwraps and the header MAC fails.",
            Envelopes.withSlots(twoSlotEnvelope, slots -> List.of(slots.getFirst()))),
        attached(
            twoSlot,
            "tamper-slot-reordered",
            "The two slots swapped; the first tried unwraps and the header MAC fails.",
            Envelopes.withSlots(twoSlotEnvelope, slots -> List.of(slots.get(1), slots.get(0)))),
        attached(
            unsigned,
            "tamper-slot-count-zero",
            "slotCount 0: no slots.",
            withRawSlots(envelope, List.of())),
        attached(
            unsigned,
            "tamper-garbage-slot-configured-key",
            "The slot names the configured key but its ek is garbage; the unwrap fails.",
            Envelopes.withSlots(
                envelope,
                slots ->
                    Envelopes.replace(slots, 0, Envelopes.withEk(slot, filled(EK_LENGTH, 0x5a))))),
        attached(
            unsigned,
            "tamper-slot-from-other-envelope",
            "A valid slot for the same key copied from another envelope; its slotId differs.",
            Envelopes.withSlots(envelope, slots -> Envelopes.replace(slots, 0, donorSlot))));
  }

  private static Slot garbageSlot(String kid) {
    return new Slot(
        Vectors.LOCAL,
        kid,
        Optional.empty(),
        List.of(new Field(SALT, filled(32, 0x11))),
        filled(EK_LENGTH, 0x22));
  }

  private static List<Slot> append(List<Slot> slots, Slot slot) {
    var copy = new ArrayList<>(slots);
    copy.add(slot);
    return copy;
  }

  /** Replaces the slots without the codec's checks, keeping the stored MAC. */
  private static byte[] withRawSlots(byte[] envelope, List<Slot> slots) {
    Header h = Envelopes.header(envelope);
    Header edited = new Header(h.headerVersion(), h.data(), slots, h.signature(), h.hdrMac());
    return Containers.attached(raw(edited), Envelopes.body(envelope));
  }

  private static byte[] raw(Header header) {
    byte[] mac = header.hdrMac();
    return concat(header.bytesBeforeMac(), new byte[] {(byte) mac.length}, mac);
  }

  // ---------------------------------------------------------------- reader forgeries

  private List<VectorFile> forgedSlots() {
    byte[] envelope = envelope(unsigned);
    Header h = Envelopes.header(envelope);
    byte[] salt = h.slots().getFirst().fields().getFirst().value();
    byte[] body = Envelopes.body(envelope);
    VectorFile donor = donor(unsigned, "aes256gcm-local-unsigned-attached-donor");
    byte[] donorEnvelope = envelope(donor);
    List<Field> donorFields = Envelopes.header(donorEnvelope).slots().getFirst().fields();
    var forger = new Forger(unsigned);
    List<Field> saltField = List.of(new Field(SALT, salt));
    return List.of(
        attached(
            unsigned,
            "tamper-slot-duplicated",
            "The configured key's slot twice, each a valid wrap of the DEK, with a valid header"
                + " MAC: only the rule against two slots with the same (alg, kid) refuses it.",
            forger.forgeSlots(
                envelope,
                h.data(),
                List.of(forger.draft("local-kid", saltField), forger.draft("local-kid", saltField)),
                body)),
        attached(
            unsigned,
            "tamper-slot-count-nine",
            "slotCount 9: the configured key's slot and eight more, every one a valid wrap of the"
                + " DEK, with a valid header MAC: only the limit of 8 slots refuses it.",
            forger.forgeSlots(envelope, h.data(), slotDrafts(forger, saltField, 9), body)),
        attached(
            unsigned,
            "tamper-commitment-two-headers-one-body",
            "A reader's header under another DEK, with a valid slot and header MAC, over this"
                + " body and its commit; the commitment check fails.",
            forger.forge(donorEnvelope, h.data(), donorFields, body)),
        attached(
            unsigned,
            "tamper-local-salt-33-bytes",
            "The LOCAL salt extended to 33 bytes (salt || 00, which HKDF maps to the same KWK),"
                + " with a valid slot and header MAC.",
            forger.forge(
                envelope, h.data(), List.of(new Field(SALT, concat(salt, new byte[1]))), body)),
        attached(
            unsigned,
            "tamper-fields-unsorted",
            "Fields salt then aaa (not sorted by name), with a valid slot and header MAC.",
            forger.forge(
                envelope,
                h.data(),
                List.of(new Field(SALT, salt), new Field("aaa", new byte[1])),
                body)),
        attached(
            unsigned,
            "tamper-fields-duplicate",
            "The salt field twice, with a valid slot and header MAC.",
            forger.forge(
                envelope, h.data(), List.of(new Field(SALT, salt), new Field(SALT, salt)), body)),
        attached(
            unsigned,
            "tamper-fields-unknown",
            "An unknown field extra beside salt, with a valid slot and header MAC.",
            forger.forge(
                envelope,
                h.data(),
                List.of(new Field("extra", new byte[1]), new Field(SALT, salt)),
                body)));
  }

  /**
   * Drafts {@code count} LOCAL slots: the configured {@code local-kid} first, then {@code extra-1},
   * {@code extra-2}, ...
   */
  static List<Slot> slotDrafts(Forger forger, List<Field> fields, int count) {
    var drafts = new ArrayList<Slot>();
    drafts.add(forger.draft("local-kid", fields));
    for (int i = 1; i < count; i++) {
      drafts.add(forger.draft("extra-" + i, fields));
    }
    return drafts;
  }

  /**
   * A reader who knows the LOCAL key: recovers the DEK of an envelope, writes one slot for the key
   * with the given stored fields (the KWK comes from the envelope's own salt), and a valid header
   * MAC for the vector's context. Nothing is checked, so it can write what the codec refuses.
   */
  static final class Forger {

    private final KeyConfig key;
    private final Context ctx;

    Forger(VectorFile v) {
      this.key = Vectors.keys(v).getFirst();
      this.ctx = Vectors.context(v);
    }

    byte[] forge(byte[] source, DataSection data, List<Field> fields, byte[] body) {
      return forgeSlots(source, data, List.of(draft(key.kid(), fields)), body);
    }

    /** A slot for {@code kid} with the key's algorithm and the given stored fields, not wrapped. */
    Slot draft(String kid, List<Field> fields) {
      return new Slot(key.alg(), kid, Optional.empty(), fields, new byte[EK_LENGTH]);
    }

    /**
     * Wraps the DEK into each drafted slot under the LOCAL key's KWK for the source's salt, then
     * writes a valid header MAC. The slots' kids need not be configured.
     */
    byte[] forgeSlots(byte[] source, DataSection data, List<Slot> drafts, byte[] body) {
      byte[] dek = Envelopes.dek(source, key);
      byte[] salt = Envelopes.header(source).slots().getFirst().fields().getFirst().value();
      List<Slot> slots = drafts.stream().map(draft -> wrap(draft, data, salt, dek)).toList();
      var signature = new SignatureSection.Absent();
      Header draftHeader = new Header(HEADER_VERSION, data, slots, signature, new byte[MAC_LENGTH]);
      try (DataKeys keys = DataKeys.derive(dek, JcaHash.SHA_256, data.enc(), 32)) {
        byte[] mac =
            HeaderMac.compute(
                keys.hash(),
                keys.hdrKey(),
                HEADER_VERSION,
                draftHeader.bytesBeforeMac(),
                ctx.encoded());
        Header header = new Header(HEADER_VERSION, data, slots, signature, mac);
        return Containers.attached(raw(header), body);
      }
    }

    private Slot wrap(Slot draft, DataSection data, byte[] salt, byte[] dek) {
      byte[] slotId = SlotCrypto.slotId(HEADER_VERSION, data, draft.alg(), draft.kid());
      var ref = new KeyRef(key.name(), key.alg(), draft.kid(), key.settings());
      byte[] aad = SlotCrypto.slotAad(slotId, Optional.empty(), draft.fieldBytes());
      try (Kwk kwk =
          new LocalHkdfKeyWrapper()
              .recoverKwk(
                  ref, Fields.of(Map.of(SALT, salt)), SlotCrypto.bindHash(JcaHash.SHA_256, slotId))
              .kwk()) {
        return Envelopes.withEk(draft, SlotCrypto.wrap(JcaHash.SHA_256, kwk, slotId, aad, dek));
      }
    }
  }

  // ---------------------------------------------------------------- helpers

  /** The same sealing as {@code base}, with other random values. */
  private static VectorFile donor(VectorFile base, String name) {
    var spec = new VectorCatalog.Spec(name, "").keys(VectorCatalog.LOCAL_KEY);
    base.optional("signer.1.alg").ifPresent(spec::signer);
    return spec.form(base.has("header") ? VectorCatalog.Form.DETACHED : VectorCatalog.Form.ATTACHED)
        .seal();
  }

  private static byte[] envelope(VectorFile v) {
    return v.hex("envelope");
  }

  private static Map<String, String> failsAt() {
    var stages = new HashMap<String, String>();
    stage(
        stages,
        "parse",
        "header-present",
        "slot-count-zero",
        "slot-count-nine",
        "slot-duplicated",
        "fields-unsorted",
        "fields-duplicate");
    stage(
        stages,
        "container",
        "text-form-padding",
        "text-form-trailing-bits",
        "detached-body-data-version");
    stage(
        stages,
        "policy",
        "unconfigured-kid",
        "forbidden-key",
        "forbidden-alg",
        "forbidden-cipher",
        "forbidden-signer",
        "unsigned-under-required",
        "edited-sig-alg",
        "edited-sid",
        "enc-sig-length");
    stage(stages, "fields", "local-salt-33-bytes", "fields-unknown");
    stage(
        stages,
        "slot-unwrap",
        "header-frame-size",
        "header-nonce-prefix",
        "edited-key-version",
        "garbage-slot-configured-key",
        "slot-from-other-envelope");
    stage(
        stages,
        "header-mac",
        "header-kid",
        "header-field",
        "wrong-context",
        "signature-stripped",
        "signature-added",
        "signature-swapped",
        "edited-sid-configured",
        "slot-added",
        "slot-removed",
        "slot-reordered");
    stage(stages, "commit", "commitment-two-headers-one-body");
    stage(
        stages,
        "signature",
        "signature-other-deployment",
        "trailer-swapped",
        "trailer-bit-flip",
        "trailer-sig-length-too-long",
        "trailer-nonzero-padding",
        "reader-new-body",
        "reader-tag-preserving");
    stage(
        stages,
        "frames",
        "frame-reorder",
        "frame-drop",
        "frame-duplicate",
        "frame-truncate",
        "frame-bit-flip",
        "frame-trailing-bytes",
        "frame-zero-frames",
        "frame-short-tail",
        "frame-empty-final-after-frame-0",
        "detached-splice",
        "trailer-dropped",
        "trailer-truncate",
        "trailer-extended");
    return Map.copyOf(stages);
  }

  private static void stage(Map<String, String> stages, String stage, String... names) {
    for (String name : names) {
      stages.put("tamper-" + name, stage);
    }
  }

  /** A fail vector from {@code base}: same configuration, no reproduction values. */
  private static VectorFile fail(VectorFile base, String name, String description) {
    String stage = FAILS_AT.get(name);
    if (stage == null) {
      throw new IllegalStateException("no fails-at stage for " + name);
    }
    return base.copy()
        .replace("name", name)
        .replace("description", description)
        .replace("expect", "fail")
        .putAfter("expect", "fails-at", stage)
        .replace("reproduce", "false")
        .removeMatching(REPRODUCTION_FIELDS);
  }

  private static VectorFile opens(
      VectorFile base, String name, String description, byte[] envelope) {
    return base.copy()
        .replace("name", name)
        .replace("description", description)
        .replace("reproduce", "false")
        .removeMatching(REPRODUCTION_FIELDS)
        .replaceHex("envelope", envelope);
  }

  private static VectorFile attached(
      VectorFile base, String name, String description, byte[] envelope) {
    return fail(base, name, description).replaceHex("envelope", envelope);
  }

  private static byte[] filled(int length, int value) {
    byte[] bytes = new byte[length];
    Arrays.fill(bytes, (byte) value);
    return bytes;
  }

  private static byte[] concat(byte[]... parts) {
    var writer = new ByteWriter();
    for (byte[] part : parts) {
      writer.raw(part);
    }
    return writer.toByteArray();
  }
}
