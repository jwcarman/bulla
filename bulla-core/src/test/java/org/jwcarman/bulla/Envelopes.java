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

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.function.UnaryOperator;
import org.jwcarman.bulla.internal.crypto.DataKeys;
import org.jwcarman.bulla.internal.crypto.JcaHash;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.header.Containers;
import org.jwcarman.bulla.internal.header.DataSection;
import org.jwcarman.bulla.internal.header.Field;
import org.jwcarman.bulla.internal.header.Form;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.HeaderCodec;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.internal.header.Slot;
import org.jwcarman.bulla.internal.keylayer.HeaderMac;
import org.jwcarman.bulla.internal.keylayer.SlotCrypto;
import org.jwcarman.bulla.internal.sig.BodyHash;
import org.jwcarman.bulla.internal.sig.SigInput;
import org.jwcarman.bulla.internal.sig.SignatureBox;
import org.jwcarman.bulla.internal.wrappers.LocalHkdfKeyWrapper;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.Kwk;

/**
 * Envelope surgery for tests. The {@code with*} methods edit the header and keep the stored MAC, as
 * an attacker without the DEK would. The {@code forge*} methods act as a reader who knows a LOCAL
 * key's secret: they recover the DEK, edit the header, rewrap and recompute the MAC.
 */
final class Envelopes {

  private static final int HEADER_VERSION = 1;

  private Envelopes() {}

  /** The key-less view of an attached envelope or a detached header, from its bytes. */
  static HeaderView view(byte[] bytes) {
    return Containers.parse(bytes).form() == Form.DETACHED_HEADER
        ? DetachedHeader.fromBytes(bytes).header()
        : Envelope.fromBytes(bytes).header();
  }

  static Header header(byte[] envelope) {
    return Containers.parse(envelope).header();
  }

  static byte[] body(byte[] envelope) {
    return Arrays.copyOfRange(envelope, Containers.parse(envelope).bodyOffset(), envelope.length);
  }

  /** The trailer of a signed envelope: its last {@code encSigLength} bytes; none if unsigned. */
  static byte[] trailer(byte[] envelope) {
    byte[] body = body(envelope);
    return Arrays.copyOfRange(body, body.length - trailerLength(envelope), body.length);
  }

  /** The frames of an envelope: its body without the trailer. */
  static byte[] frames(byte[] envelope) {
    byte[] body = body(envelope);
    return Arrays.copyOf(body, body.length - trailerLength(envelope));
  }

  private static int trailerLength(byte[] envelope) {
    return header(envelope).signature() instanceof SignatureSection.Present present
        ? present.encSigLength()
        : 0;
  }

  /** Replaces the body, keeping the container and header as they are. */
  static byte[] withBody(byte[] envelope, byte[] body) {
    var parsed = Containers.parse(envelope);
    return Containers.attached(parsed.headerBytes(), body);
  }

  /** Replaces the trailer after the frames with {@code trailer}, of any length. */
  static byte[] withTrailer(byte[] envelope, byte[] trailer) {
    return withBody(envelope, concat(frames(envelope), trailer));
  }

  static byte[] concat(byte[]... parts) {
    var writer = new ByteWriter();
    for (byte[] part : parts) {
      writer.raw(part);
    }
    return writer.toByteArray();
  }

  /** The hash the slot suite declares, as {@link ConfigFixtures#wrapper} constructs it. */
  static JcaHash slotHash(String alg) {
    return JcaHash.of(ConfigFixtures.wrapper(alg).orElseThrow().hash());
  }

  /** The hash each data suite declares: SHA-384 for {@code AES-256-GCM-SHA384}, else SHA-256. */
  static JcaHash hashOf(String enc) {
    return enc.equals(Ciphers.AES_256_GCM_SHA384) ? JcaHash.SHA_384 : JcaHash.SHA_256;
  }

  /**
   * Decrypts a signed envelope's trailer under the data key recovered through {@code key}, a LOCAL
   * key, and returns the padded {@code sigPlain}: {@code u16 sigLength || sig || zero padding}.
   */
  static byte[] sigPlain(byte[] envelope, KeyConfig key) {
    var present = (SignatureSection.Present) header(envelope).signature();
    try (var box =
        new SignatureBox(
            hashOf(header(envelope).data().enc()),
            dek(envelope, key),
            present.sigSalt(),
            present.sigAlg(),
            present.sid())) {
      return box.open(trailer(envelope));
    }
  }

  /** The signature in a signed envelope's trailer, as {@link #sigPlain} recovers it. */
  static byte[] signature(byte[] envelope, KeyConfig key) {
    byte[] plain = sigPlain(envelope, key);
    int length = (plain[0] & 0xFF) << 8 | plain[1] & 0xFF;
    return Arrays.copyOfRange(plain, 2, 2 + length);
  }

  /**
   * Checks the signature in a LOCAL envelope's header directly: decrypted under the data key
   * recovered through {@code key}, it verifies with {@code publicKey} over exactly the spec's
   * {@code sigInput} for the test deployment, data section, context and frames.
   */
  static boolean signatureVerifies(byte[] envelope, KeyConfig key, Context ctx, PublicKey publicKey)
      throws GeneralSecurityException {
    Header h = header(envelope);
    var present = (SignatureSection.Present) h.signature();
    byte[] frames = frames(envelope);
    BodyHash bodyHash = new BodyHash(JcaHash.SHA_256);
    bodyHash.update(frames, 0, frames.length);
    byte[] input =
        new SigInput(
                EngineFixtures.DEPLOYMENT,
                present.sigAlg(),
                present.sid(),
                h.data(),
                ctx.encoded(),
                JcaHash.SHA_256)
            .withBodyHash(bodyHash.digest());
    var verifier = Signature.getInstance("ML-DSA");
    verifier.initVerify(publicKey);
    verifier.update(input);
    return verifier.verify(signature(envelope, key));
  }

  /**
   * Encrypts {@code sigPlain} as a reader would, under the signature box of the envelope's own
   * header, and returns the envelope with it as the trailer.
   */
  static byte[] withSealedTrailer(byte[] envelope, KeyConfig key, byte[] sigPlain) {
    var present = (SignatureSection.Present) header(envelope).signature();
    try (var box =
        new SignatureBox(
            hashOf(header(envelope).data().enc()),
            dek(envelope, key),
            present.sigSalt(),
            present.sigAlg(),
            present.sid())) {
      return withTrailer(envelope, box.seal(sigPlain));
    }
  }

  /** Returns {@code u16 sig.length || sig || zero padding} of {@code 2 + max} bytes. */
  static byte[] padded(byte[] sig, int max) {
    return Arrays.copyOf(
        concat(new byte[] {(byte) (sig.length >> 8), (byte) sig.length}, sig), 2 + max);
  }

  /** Returns a copy with one bit flipped at {@code index}. */
  static byte[] flip(byte[] bytes, int index) {
    byte[] copy = bytes.clone();
    copy[index] ^= 1;
    return copy;
  }

  /**
   * Returns a copy with one bit of the header's {@code noncePrefix} flipped: an envelope that still
   * parses, so the change can only be caught by authentication (spec section 6.2 layout).
   */
  static byte[] tamperedNonce(byte[] envelope) {
    return flip(envelope, noncePrefixOffset(envelope));
  }

  /**
   * The offset of the first {@code noncePrefix} byte of an attached envelope: the container prefix,
   * then {@code dataVersion} (u8), {@code enc} (str8) and {@code frameSize} (u32).
   */
  static int noncePrefixOffset(byte[] envelope) {
    var parsed = Containers.parse(envelope);
    int containerPrefix = parsed.bodyOffset() - parsed.headerBytes().length;
    int enc = parsed.header().data().enc().getBytes(StandardCharsets.UTF_8).length;
    return containerPrefix + Byte.BYTES + Byte.BYTES + enc + Integer.BYTES;
  }

  /** Replaces the header, keeping the body; the header keeps whatever MAC it carries. */
  static byte[] withHeader(byte[] envelope, Header header) {
    return Containers.attached(HeaderCodec.encode(header), body(envelope));
  }

  static byte[] withSlots(byte[] envelope, UnaryOperator<List<Slot>> edit) {
    Header h = header(envelope);
    return withHeader(
        envelope,
        new Header(h.headerVersion(), h.data(), edit.apply(h.slots()), h.signature(), h.hdrMac()));
  }

  static byte[] withSignature(byte[] envelope, SignatureSection signature) {
    Header h = header(envelope);
    return withHeader(
        envelope, new Header(h.headerVersion(), h.data(), h.slots(), signature, h.hdrMac()));
  }

  /** Replaces slot {@code index} with {@code replacement}. */
  static List<Slot> replace(List<Slot> slots, int index, Slot replacement) {
    var copy = new ArrayList<>(slots);
    copy.set(index, replacement);
    return copy;
  }

  static Slot withEk(Slot slot, byte[] ek) {
    return new Slot(slot.alg(), slot.kid(), slot.keyVersion(), slot.fields(), ek);
  }

  static Slot withFields(Slot slot, List<Field> fields) {
    return new Slot(slot.alg(), slot.kid(), slot.keyVersion(), fields, slot.ek());
  }

  /**
   * Recovers the DEK through the first slot, which must be for {@code key}: a LOCAL key, or an
   * ML-KEM key with its private key.
   */
  static byte[] dek(byte[] envelope, KeyConfig key) {
    Header h = header(envelope);
    Slot slot = h.slots().getFirst();
    byte[] slotId = SlotCrypto.slotId(HEADER_VERSION, h.data(), slot.alg(), slot.kid());
    var recovered =
        ConfigFixtures.wrapper(key.alg())
            .orElseThrow()
            .recoverKwk(ref(key), fields(slot), SlotCrypto.bindHash(slotHash(slot.alg()), slotId));
    try (Kwk kwk = recovered.kwk()) {
      byte[] aad = SlotCrypto.slotAad(slotId, slot.keyVersion(), slot.fieldBytes());
      return SlotCrypto.unwrap(slotHash(slot.alg()), kwk, slotId, aad, slot.ek());
    }
  }

  /**
   * Re-seals a single-slot LOCAL envelope's header under the same DEK with a new data section and
   * signature section: a fresh slot for {@code localKey}, then a valid MAC for {@code ctx}. The
   * body is kept as it is.
   */
  static byte[] forge(
      byte[] envelope,
      Context ctx,
      KeyConfig localKey,
      DataSection data,
      SignatureSection signature) {
    byte[] dek = dek(envelope, localKey);
    byte[] slotId = SlotCrypto.slotId(HEADER_VERSION, data, localKey.alg(), localKey.kid());
    var fresh =
        new LocalHkdfKeyWrapper()
            .newKwk(ref(localKey), SlotCrypto.bindHash(JcaHash.SHA_256, slotId));
    List<Field> fieldList =
        fresh.fields().names().stream()
            .map(name -> new Field(name, fresh.fields().require(name)))
            .toList();
    Slot draft =
        new Slot(localKey.alg(), localKey.kid(), fresh.keyVersion(), fieldList, new byte[48]);
    byte[] aad = SlotCrypto.slotAad(slotId, fresh.keyVersion(), draft.fieldBytes());
    Slot slot;
    try (Kwk kwk = fresh.kwk()) {
      slot = withEk(draft, SlotCrypto.wrap(JcaHash.SHA_256, kwk, slotId, aad, dek));
    }
    Header unsigned =
        new Header(
            HEADER_VERSION, data, List.of(slot), signature, new byte[hashOf(data.enc()).length()]);
    try (DataKeys keys = DataKeys.derive(dek, hashOf(data.enc()), data.enc(), 32)) {
      byte[] mac =
          HeaderMac.compute(
              keys.hash(), keys.hdrKey(), HEADER_VERSION, unsigned.bytesBeforeMac(), ctx.encoded());
      return withHeader(envelope, new Header(HEADER_VERSION, data, List.of(slot), signature, mac));
    }
  }

  /**
   * Strips the signature as anyone who knows the data key can: the signature section becomes
   * absent, the trailer is cut off the frames, and the header MAC is recomputed for {@code ctx}
   * under {@code dek}. The slots and the frames are kept as they are.
   */
  static byte[] stripped(byte[] envelope, Context ctx, byte[] dek) {
    Header h = header(envelope);
    var absent = new SignatureSection.Absent();
    Header draft =
        new Header(HEADER_VERSION, h.data(), h.slots(), absent, new byte[h.hdrMac().length]);
    try (DataKeys keys = DataKeys.derive(dek, hashOf(h.data().enc()), h.data().enc(), 32)) {
      byte[] mac =
          HeaderMac.compute(
              keys.hash(), keys.hdrKey(), HEADER_VERSION, draft.bytesBeforeMac(), ctx.encoded());
      byte[] headerBytes =
          HeaderCodec.encode(new Header(HEADER_VERSION, h.data(), h.slots(), absent, mac));
      return Containers.attached(headerBytes, frames(envelope));
    }
  }

  private static KeyRef ref(KeyConfig key) {
    return new KeyRef(key.name(), key.alg(), key.kid(), key.settings());
  }

  private static Fields fields(Slot slot) {
    var map = new LinkedHashMap<String, byte[]>();
    slot.fields().forEach(field -> map.put(field.name(), field.value()));
    return Fields.of(map);
  }
}
