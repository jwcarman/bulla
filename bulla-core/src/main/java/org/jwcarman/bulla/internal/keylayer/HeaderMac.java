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
package org.jwcarman.bulla.internal.keylayer;

import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.internal.crypto.ConstantTime;
import org.jwcarman.bulla.internal.crypto.Hmac;
import org.jwcarman.bulla.internal.crypto.SuiteHash;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.format.Labels;

/** The header MAC (§6.4), which also authenticates the context. */
public final class HeaderMac {

  private HeaderMac() {}

  /**
   * Returns {@code HMAC-H(hdrKey, label(key1/header) ‖ u8 headerVersion ‖ bytesBeforeMac ‖
   * bytes16(ctxBytes))}, where H is the data cipher suite's hash.
   */
  public static byte[] compute(
      SuiteHash hash, byte[] hdrKey, int headerVersion, byte[] bytesBeforeMac, byte[] ctxBytes) {
    byte[] prefix =
        new ByteWriter().raw(Labels.label("key1/header")).u8(headerVersion).toByteArray();
    byte[] context = new ByteWriter().bytes16(ctxBytes).toByteArray();
    return Hmac.mac(hash, hdrKey, prefix, bytesBeforeMac, context);
  }

  /**
   * Checks {@code expected} in constant time.
   *
   * @throws EnvelopeOpenException if it does not match
   */
  public static void verify(
      SuiteHash hash,
      byte[] hdrKey,
      int headerVersion,
      byte[] bytesBeforeMac,
      byte[] ctxBytes,
      byte[] expected) {
    byte[] actual = compute(hash, hdrKey, headerVersion, bytesBeforeMac, ctxBytes);
    if (!ConstantTime.equals(actual, expected)) {
      throw new EnvelopeOpenException();
    }
  }
}
