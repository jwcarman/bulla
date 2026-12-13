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
package org.jwcarman.bulla.internal.sig;

import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.format.Labels;
import org.jwcarman.bulla.internal.header.DataSection;

/** Builds the bytes a writer signs (spec section 9). */
public final class SigInput {

  private SigInput() {}

  /**
   * Returns {@code label(sig1) ‖ str8(deployment) ‖ str8(sigAlg) ‖ str8(sid) ‖ u8 dataVersion ‖
   * str8(enc) ‖ u32 frameSize ‖ noncePrefix ‖ commit ‖ bytes16(ctxBytes)}.
   *
   * @param ctxBytes the encoded context (spec section 6.3)
   */
  public static byte[] build(
      String deployment, String sigAlg, String sid, DataSection data, byte[] ctxBytes) {
    return new ByteWriter()
        .raw(Labels.label("sig1"))
        .str8(deployment)
        .str8(sigAlg)
        .str8(sid)
        .raw(data.encode())
        .bytes16(ctxBytes)
        .toByteArray();
  }
}
