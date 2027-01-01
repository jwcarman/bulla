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

import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import org.jwcarman.bulla.internal.header.DataSection;
import org.jwcarman.bulla.internal.header.Field;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.HeaderCodec;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.internal.header.Slot;

/**
 * Encoded headers no configured Bulla could produce, for tests of the key-less reading. Kept apart
 * from the tests because they need the internal {@code Header}, whose name the public one shares.
 */
final class HeaderFixtures {

  static final String KID = "a\r\nb\u001B[31m\u0000\u202Ec";
  static final String SID = "s\r\n\u001B\u0000\u202E";

  private HeaderFixtures() {}

  static byte[] filled(int length, int value) {
    byte[] bytes = new byte[length];
    Arrays.fill(bytes, (byte) value);
    return bytes;
  }

  /**
   * An encoded header with an unknown cipher, an unknown slot alg with a key version and a large
   * field, and an unknown signature algorithm.
   */
  static byte[] foreign() {
    var data = new DataSection(1, "FUTURE-CIPHER-9", 1_048_576, filled(7, 1), filled(32, 2));
    var slots =
        List.of(
            new Slot(
                "FUTURE-KEM",
                "dr-key",
                Optional.of("v7"),
                List.of(new Field("ct", filled(1568, 0x5A))),
                filled(48, 3)),
            new Slot("LOCAL-HKDF-SHA256", "a-kid", Optional.empty(), List.of(), filled(48, 4)));
    var signature = new SignatureSection.Present("FUTURE-SIG", "dr-sid", filled(32, 5), 100);
    return HeaderCodec.encode(new Header(1, data, slots, signature, filled(32, 7)));
  }

  /** An encoded header, never sealed by anything, with one slot for each of {@code slots}. */
  static byte[] naming(Slot... slots) {
    var data = new DataSection(1, "AES-256-GCM-SHA256", 65_536, filled(7, 1), filled(32, 2));
    return HeaderCodec.encode(
        new Header(1, data, List.of(slots), new SignatureSection.Absent(), filled(32, 7)));
  }

  /** A slot that names a key and holds nothing that could open. */
  static Slot slot(String alg, String kid) {
    return new Slot(alg, kid, Optional.empty(), List.of(), filled(48, 3));
  }

  /** An encoded header whose every string holds control, format or separator characters. */
  static byte[] hostile() {
    var data = new DataSection(1, "ENC\u001B[2J", 4096, filled(7, 1), filled(32, 2));
    var slot = new Slot("ALG\r\n", KID, Optional.of("v\\1\uDB40\uDC01"), List.of(), filled(48, 3));
    var signature = new SignatureSection.Present("SIG\u0000", SID, filled(32, 5), 100);
    return HeaderCodec.encode(new Header(1, data, List.of(slot), signature, filled(32, 7)));
  }
}
