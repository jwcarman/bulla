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
package org.jwcarman.bulla.internal.frame;

/** The empty trailer of an unsigned body: it holds no key and accepts only zero bytes. */
enum NoTrailer implements TrailerSealer, TrailerOpener {
  INSTANCE;

  @Override
  public int length() {
    return 0;
  }

  @Override
  public void update(byte[] bytes, int offset, int length) {
    // nothing is hashed for an unsigned body
  }

  @Override
  public byte[] finish() {
    return new byte[0];
  }

  @Override
  public void verify(byte[] trailer) {
    // FrameOpener and FramingInputStream hand over exactly length() bytes, which is none
  }

  @Override
  public void close() {
    // holds no key
  }
}
