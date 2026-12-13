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
import org.jwcarman.bulla.Cipher;
import org.jwcarman.bulla.internal.format.ByteWriter;

/** Builders for valid headers and for hand-assembled, possibly malformed, header bytes. */
final class HeaderFixtures {

  static final byte[] ABSENT_SIGNATURE = {0};

  private HeaderFixtures() {}

  static byte[] filled(int length, int value) {
    byte[] bytes = new byte[length];
    Arrays.fill(bytes, (byte) value);
    return bytes;
  }

  static DataSection data() {
    return new DataSection(1, Cipher.AES_256_GCM, 65536, filled(7, 0x11), filled(32, 0x22));
  }

  static Slot slot(String alg, String kid) {
    return new Slot(alg, kid, Optional.empty(), List.of(), filled(48, 0x33));
  }

  static Header header(int slotCount, boolean signed) {
    List<Slot> slots = new ArrayList<>();
    for (int i = 0; i < slotCount; i++) {
      slots.add(
          new Slot(
              "LOCAL",
              "key-" + i,
              Optional.of("v" + i),
              List.of(new Field("a", filled(3, i)), new Field("b", filled(5, i))),
              filled(48, 0x40 + i)));
    }
    SignatureSection signature =
        signed
            ? new SignatureSection.Present(
                "ML-DSA-65", "signer-1", filled(32, 0x55), filled(3309 + 16, 0x66))
            : new SignatureSection.Absent();
    return new Header(1, data(), slots, signature, filled(32, 0x77));
  }

  // ---- raw assembly -------------------------------------------------------

  static byte[] rawData(int dataVersion, String enc, long frameSize) {
    return new ByteWriter()
        .u8(dataVersion)
        .str8(enc)
        .u32(frameSize)
        .raw(filled(7, 0x11))
        .raw(filled(32, 0x22))
        .toByteArray();
  }

  static byte[] rawData() {
    return rawData(1, "AES-256-GCM", 65536);
  }

  static byte[] fieldBytes(Field... fields) {
    return fieldBytes(fields.length, fields);
  }

  static byte[] fieldBytes(int declaredCount, Field... fields) {
    ByteWriter writer = new ByteWriter().u8(declaredCount);
    for (Field field : fields) {
      writer.str8(field.name()).bytes16(field.value());
    }
    return writer.toByteArray();
  }

  static byte[] rawSlot(String alg, String kid, byte[] fieldBytes) {
    return new ByteWriter()
        .str8(alg)
        .str16(kid)
        .str8("")
        .raw(fieldBytes)
        .raw(filled(48, 0x33))
        .toByteArray();
  }

  static byte[] rawSlot(String alg, String kid) {
    return rawSlot(alg, kid, fieldBytes());
  }

  static byte[] rawHeader(byte[] data, int slotCount, List<byte[]> slots, byte[] signature) {
    ByteWriter writer = new ByteWriter().raw(data).u8(slotCount);
    for (byte[] slot : slots) {
      writer.raw(slot);
    }
    return writer.raw(signature).raw(filled(32, 0x77)).toByteArray();
  }

  static byte[] rawHeader(List<byte[]> slots) {
    return rawHeader(rawData(), slots.size(), slots, ABSENT_SIGNATURE);
  }

  static byte[] rawSignature(String sigAlg, String sid, int encSigLength) {
    return new ByteWriter()
        .u8(1)
        .str8(sigAlg)
        .str8(sid)
        .raw(filled(32, 0x55))
        .u16(encSigLength)
        .raw(filled(encSigLength, 0x66))
        .toByteArray();
  }

  static byte[] concat(byte[]... parts) {
    ByteWriter writer = new ByteWriter();
    for (byte[] part : parts) {
      writer.raw(part);
    }
    return writer.toByteArray();
  }
}
