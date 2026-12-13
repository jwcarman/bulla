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
import java.util.Objects;

/**
 * The result of parsing a container's prefix.
 *
 * @param form which container this is
 * @param header the decoded header, or {@code null} for a detached body
 * @param dataVersion the header's {@code dataVersion}, or the body's own for a detached body
 * @param headerBytes the header exactly as stored; empty for a detached body
 * @param bodyOffset the number of input bytes consumed by the container prefix and header
 */
public record Parsed(
    Form form, Header header, int dataVersion, byte[] headerBytes, int bodyOffset) {

  public Parsed {
    Objects.requireNonNull(form);
    headerBytes = headerBytes.clone();
  }

  @Override
  public byte[] headerBytes() {
    return headerBytes.clone();
  }

  @Override
  public boolean equals(Object other) {
    return other
            instanceof
            Parsed(
                var otherForm,
                var otherHeader,
                var otherDataVersion,
                var otherHeaderBytes,
                var otherBodyOffset)
        && form == otherForm
        && Objects.equals(header, otherHeader)
        && dataVersion == otherDataVersion
        && Arrays.equals(headerBytes, otherHeaderBytes)
        && bodyOffset == otherBodyOffset;
  }

  @Override
  public int hashCode() {
    return Objects.hash(form, header, dataVersion, Arrays.hashCode(headerBytes), bodyOffset);
  }

  @Override
  public String toString() {
    return "Parsed[form="
        + form
        + ", dataVersion="
        + dataVersion
        + ", headerBytes="
        + headerBytes.length
        + " bytes, bodyOffset="
        + bodyOffset
        + "]";
  }
}
