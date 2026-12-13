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

import org.jwcarman.bulla.internal.crypto.SuiteHash;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.format.Labels;
import org.jwcarman.bulla.internal.header.DataSection;

/**
 * The writer signature's input (spec section 9): {@code label(sig1) ‖ str8(deployment) ‖
 * str8(sigAlg) ‖ str8(sid) ‖ u8 dataVersion ‖ str8(enc) ‖ u32 frameSize ‖ noncePrefix ‖
 * bytes8(commit) ‖ bytes16(ctxBytes) ‖ bodyHash}. Everything but {@code bodyHash} is known before
 * the first frame, so it is built once and completed when the body has been hashed.
 */
public final class SigInput {

  private final byte[] prefix;
  private final SuiteHash hash;

  /**
   * Builds the part of the input that is known before the first frame.
   *
   * @param ctxBytes the encoded context (spec section 6.3)
   * @param hash the data cipher suite's hash
   */
  public SigInput(
      String deployment,
      String sigAlg,
      String sid,
      DataSection data,
      byte[] ctxBytes,
      SuiteHash hash) {
    this.prefix =
        new ByteWriter()
            .raw(Labels.label("sig1"))
            .str8(deployment)
            .str8(sigAlg)
            .str8(sid)
            .raw(data.encode())
            .bytes16(ctxBytes)
            .toByteArray();
    this.hash = hash;
  }

  /** The data cipher suite's hash, which makes the body hash and keys the signature box. */
  public SuiteHash hash() {
    return hash;
  }

  /** Returns the whole input: the prefix, then {@code bodyHash}, unprefixed. */
  public byte[] withBodyHash(byte[] bodyHash) {
    return new ByteWriter().raw(prefix).raw(bodyHash).toByteArray();
  }

  /** Prints nothing derived from the context. */
  @Override
  public String toString() {
    return "SigInput[" + prefix.length + " bytes]";
  }
}
