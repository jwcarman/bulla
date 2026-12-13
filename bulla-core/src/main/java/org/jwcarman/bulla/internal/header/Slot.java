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

import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import org.jwcarman.bulla.internal.format.ByteWriter;

/** One key slot: the wrapped data key plus whatever the key wrapper recorded about the wrap. */
public record Slot(
    String alg, String kid, Optional<String> keyVersion, List<Field> fields, byte[] ek) {

  private static final int EK_LENGTH = 48;

  public Slot {
    Objects.requireNonNull(alg);
    Objects.requireNonNull(kid);
    Objects.requireNonNull(keyVersion);
    fields = List.copyOf(fields);
    if (ek.length != EK_LENGTH) {
      throw new IllegalArgumentException("ek must be 48 bytes");
    }
    ek = ek.clone();
  }

  @Override
  public byte[] ek() {
    return ek.clone();
  }

  /** Returns {@code u8 fieldCount ‖ (str8(name) ‖ bytes16(value))*} exactly as stored. */
  public byte[] fieldBytes() {
    ByteWriter writer = new ByteWriter().u8(fields.size());
    for (Field field : fields) {
      writer.str8(field.name()).bytes16(field.value());
    }
    return writer.toByteArray();
  }

  @Override
  public boolean equals(Object other) {
    return other
            instanceof
            Slot(
                String otherAlg,
                String otherKid,
                Optional<String> otherKeyVersion,
                List<Field> otherFields,
                byte[] otherEk)
        && alg.equals(otherAlg)
        && kid.equals(otherKid)
        && keyVersion.equals(otherKeyVersion)
        && fields.equals(otherFields)
        && Arrays.equals(ek, otherEk);
  }

  @Override
  public int hashCode() {
    return Objects.hash(alg, kid, keyVersion, fields, Arrays.hashCode(ek));
  }

  @Override
  public String toString() {
    return "Slot[alg="
        + alg
        + ", kid="
        + kid
        + ", keyVersion="
        + keyVersion
        + ", fields="
        + fields
        + ", ek="
        + ek.length
        + " bytes]";
  }
}
