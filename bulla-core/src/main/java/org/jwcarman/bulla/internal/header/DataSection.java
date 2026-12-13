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
import org.jwcarman.bulla.internal.crypto.SuiteHash;
import org.jwcarman.bulla.internal.format.ByteWriter;

/**
 * The data section of a header (§6.2): how the body frames were produced.
 *
 * @param dataVersion the data format version
 * @param enc the data cipher id, which need not be known here
 * @param frameSize the plaintext bytes per non-final frame
 * @param noncePrefix the 7-byte nonce prefix
 * @param commit the 32-byte key commitment
 */
public record DataSection(
    int dataVersion, String enc, int frameSize, byte[] noncePrefix, byte[] commit) {

  static final int NONCE_PREFIX_LENGTH = 7;

  public DataSection {
    Objects.requireNonNull(enc);
    if (noncePrefix.length != NONCE_PREFIX_LENGTH) {
      throw new IllegalArgumentException("noncePrefix must be 7 bytes");
    }
    if (commit.length != SuiteHash.of(enc).length()) {
      throw new IllegalArgumentException("commit must be as long as the suite's hash");
    }
    noncePrefix = noncePrefix.clone();
    commit = commit.clone();
  }

  @Override
  public byte[] noncePrefix() {
    return noncePrefix.clone();
  }

  @Override
  public byte[] commit() {
    return commit.clone();
  }

  /** Returns {@code u8 dataVersion ‖ str8(enc) ‖ u32 frameSize ‖ noncePrefix ‖ commit}. */
  public byte[] encode() {
    return new ByteWriter()
        .u8(dataVersion)
        .str8(enc)
        .u32(frameSize)
        .raw(noncePrefix)
        .raw(commit)
        .toByteArray();
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof DataSection that && sameAs(that);
  }

  private boolean sameAs(DataSection that) {
    return dataVersion == that.dataVersion
        && enc.equals(that.enc)
        && frameSize == that.frameSize
        && Arrays.equals(noncePrefix, that.noncePrefix)
        && Arrays.equals(commit, that.commit);
  }

  @Override
  public int hashCode() {
    return Objects.hash(
        dataVersion, enc, frameSize, Arrays.hashCode(noncePrefix), Arrays.hashCode(commit));
  }

  @Override
  public String toString() {
    return "DataSection[dataVersion="
        + dataVersion
        + ", enc="
        + enc
        + ", frameSize="
        + frameSize
        + "]";
  }
}
