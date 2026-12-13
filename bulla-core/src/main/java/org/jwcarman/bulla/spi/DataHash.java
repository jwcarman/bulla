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
package org.jwcarman.bulla.spi;

/**
 * The hash H of a data cipher suite (spec section 6.4), which a {@link DataCipher} declares. Core
 * uses it for every derivation from the data key, the header MAC, the signature's body hash and the
 * signature box, and it fixes the length of the header's {@code commit} and {@code hdrMac}.
 */
public enum DataHash {

  /** SHA-256: 32-byte {@code commit} and {@code hdrMac}. Both built-in ciphers use it. */
  SHA_256,

  /** SHA-384: 48-byte {@code commit} and {@code hdrMac}. */
  SHA_384
}
