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
import org.jwcarman.bulla.internal.crypto.SuiteHash;

/** A decoded envelope header (§6.2). */
public record Header(
    int headerVersion,
    DataSection data,
    List<Slot> slots,
    SignatureSection signature,
    byte[] hdrMac) {

  public Header {
    Objects.requireNonNull(data);
    Objects.requireNonNull(signature);
    slots = List.copyOf(slots);
    if (hdrMac.length != SuiteHash.of(data.enc()).length()) {
      throw new IllegalArgumentException("hdrMac must be as long as the suite's hash");
    }
    hdrMac = hdrMac.clone();
  }

  @Override
  public byte[] hdrMac() {
    return hdrMac.clone();
  }

  /** Returns every header byte from {@code dataVersion} up to, not including, {@code hdrMac}. */
  public byte[] bytesBeforeMac() {
    return HeaderCodec.encodeBeforeMac(this);
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof Header that && sameAs(that);
  }

  private boolean sameAs(Header that) {
    return headerVersion == that.headerVersion
        && data.equals(that.data)
        && slots.equals(that.slots)
        && signature.equals(that.signature)
        && Arrays.equals(hdrMac, that.hdrMac);
  }

  @Override
  public int hashCode() {
    return Objects.hash(headerVersion, data, slots, signature, Arrays.hashCode(hdrMac));
  }

  @Override
  public String toString() {
    return "Header[headerVersion="
        + headerVersion
        + ", data="
        + data
        + ", slots="
        + slots
        + ", signature="
        + signature
        + "]";
  }
}
