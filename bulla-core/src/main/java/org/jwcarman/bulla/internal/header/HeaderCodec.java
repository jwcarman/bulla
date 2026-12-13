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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.internal.crypto.SuiteHash;
import org.jwcarman.bulla.internal.format.ByteReader;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.format.Utf8;

/**
 * Encodes and decodes the §6.2 header. Decoding applies every structural limit; per-algorithm field
 * rules belong to the key wrappers.
 */
public final class HeaderCodec {

  /** The largest header, in bytes, that any reader accepts. */
  public static final int MAX_HEADER_BYTES = 131072;

  static final int HEADER_VERSION = 1;
  private static final int DATA_VERSION = 1;
  private static final int MIN_FRAME_SIZE = 4096;
  private static final int MAX_FRAME_SIZE = 4194304;
  private static final int MAX_SLOTS = 8;
  private static final int MAX_KID_BYTES = 2048;
  private static final int MAX_FIELDS = 16;

  /** The bytes16 maximum: room for a FrodoKEM-1344 ciphertext (21696 bytes) in one field. */
  private static final int MAX_FIELD_VALUE = 65535;

  private static final int EK_LENGTH = 48;

  private HeaderCodec() {}

  /**
   * Serializes a header.
   *
   * @throws IllegalArgumentException if the header could not be read back, that is, it violates a
   *     format limit
   */
  public static byte[] encode(Header header) {
    byte[] bytes = new ByteWriter().raw(encodeBeforeMac(header)).raw(header.hdrMac()).toByteArray();
    Header readBack;
    try {
      readBack = decode(bytes);
    } catch (EnvelopeOpenException _) {
      throw new IllegalArgumentException("header violates the envelope format limits");
    }
    if (!readBack.equals(header)) {
      throw new IllegalArgumentException("header does not survive encoding unchanged");
    }
    return bytes;
  }

  static byte[] encodeBeforeMac(Header header) {
    ByteWriter writer = new ByteWriter().raw(header.data().encode()).u8(header.slots().size());
    for (Slot slot : header.slots()) {
      writer
          .str8(slot.alg())
          .str16(slot.kid())
          .str8(slot.keyVersion().orElse(""))
          .raw(slot.fieldBytes())
          .raw(slot.ek());
    }
    switch (header.signature()) {
      case SignatureSection.Absent _ -> writer.u8(0);
      case SignatureSection.Present present ->
          writer
              .u8(1)
              .str8(present.sigAlg())
              .str8(present.sid())
              .raw(present.sigSalt())
              .u16(present.encSigLength());
    }
    return writer.toByteArray();
  }

  /**
   * Parses header bytes, which must be consumed exactly.
   *
   * @throws EnvelopeOpenException if the bytes are not a well-formed header within every limit
   */
  public static Header decode(byte[] headerBytes) {
    if (headerBytes.length > MAX_HEADER_BYTES) {
      throw new EnvelopeOpenException();
    }
    ByteReader reader = new ByteReader(headerBytes);
    DataSection data = readData(reader);
    int slotCount = reader.u8();
    refuseUnless(slotCount >= 1 && slotCount <= MAX_SLOTS);
    List<Slot> slots = new ArrayList<>(slotCount);
    for (int i = 0; i < slotCount; i++) {
      Slot slot = readSlot(reader);
      refuseUnless(noSlotWithSameIdentity(slots, slot));
      slots.add(slot);
    }
    SignatureSection signature = readSignature(reader);
    byte[] hdrMac = reader.raw(SuiteHash.of(data.enc()).length());
    reader.requireEnd();
    return new Header(HEADER_VERSION, data, slots, signature, hdrMac);
  }

  private static DataSection readData(ByteReader reader) {
    refuseUnless(reader.u8() == DATA_VERSION);
    String enc = reader.ascii8();
    long frameSize = reader.u32();
    refuseUnless(frameSize >= MIN_FRAME_SIZE && frameSize <= MAX_FRAME_SIZE);
    byte[] noncePrefix = reader.raw(DataSection.NONCE_PREFIX_LENGTH);
    byte[] commit = reader.raw(SuiteHash.of(enc).length());
    return new DataSection(DATA_VERSION, enc, (int) frameSize, noncePrefix, commit);
  }

  private static Slot readSlot(ByteReader reader) {
    String alg = reader.ascii8();
    String kid = Utf8.decode(reader.bytes16(MAX_KID_BYTES));
    String keyVersion = reader.str8();
    int fieldCount = reader.u8();
    refuseUnless(fieldCount <= MAX_FIELDS);
    List<Field> fields = new ArrayList<>(fieldCount);
    byte[] previousName = null;
    for (int i = 0; i < fieldCount; i++) {
      String name = reader.ascii8();
      byte[] nameBytes = Utf8.encode(name);
      refuseUnless(previousName == null || Arrays.compareUnsigned(previousName, nameBytes) < 0);
      previousName = nameBytes;
      fields.add(new Field(name, reader.bytes16(MAX_FIELD_VALUE)));
    }
    byte[] ek = reader.raw(EK_LENGTH);
    return new Slot(
        alg, kid, keyVersion.isEmpty() ? Optional.empty() : Optional.of(keyVersion), fields, ek);
  }

  private static SignatureSection readSignature(ByteReader reader) {
    int present = reader.u8();
    if (present == 0) {
      return new SignatureSection.Absent();
    }
    refuseUnless(present == 1);
    String sigAlg = reader.ascii8();
    String sid = reader.str8();
    byte[] sigSalt = reader.raw(SignatureSection.Present.SALT_LENGTH);
    int encSigLength = reader.u16();
    return new SignatureSection.Present(sigAlg, sid, sigSalt, encSigLength);
  }

  private static boolean noSlotWithSameIdentity(List<Slot> slots, Slot candidate) {
    for (Slot existing : slots) {
      if (existing.alg().equals(candidate.alg()) && existing.kid().equals(candidate.kid())) {
        return false;
      }
    }
    return true;
  }

  private static void refuseUnless(boolean condition) {
    if (!condition) {
      throw new EnvelopeOpenException();
    }
  }
}
