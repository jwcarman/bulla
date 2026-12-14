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
package org.jwcarman.bulla.pkcs11;

import java.security.GeneralSecurityException;

/** A secret key held on a token, used only through the token. */
interface HsmKey {

  /**
   * Computes the key's HMAC ({@link Prf}) under the held key, on the token.
   *
   * @param message the input
   * @return the MAC, 32 bytes for HMAC-SHA256 and 48 for HMAC-SHA384
   * @throws GeneralSecurityException if the token refuses or fails; it may also throw the
   *     provider's unchecked {@code ProviderException}
   */
  byte[] hmac(byte[] message) throws GeneralSecurityException;
}
