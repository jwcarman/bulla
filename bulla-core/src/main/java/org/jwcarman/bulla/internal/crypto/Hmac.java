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
package org.jwcarman.bulla.internal.crypto;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.jwcarman.bulla.BullaConfigurationException;

/** HMAC-SHA256. */
public final class Hmac {

  private static final String ALGORITHM = "HmacSHA256";

  private Hmac() {}

  /**
   * Looks up HmacSHA256, and nothing more: a startup check.
   *
   * @throws BullaConfigurationException if no provider offers it
   */
  public static void checkAvailable() {
    mac();
  }

  /**
   * Returns HMAC-SHA256 of the concatenation of {@code parts} under {@code key}.
   *
   * @throws BullaConfigurationException if no provider offers HmacSHA256
   */
  public static byte[] sha256(byte[] key, byte[]... parts) {
    Mac mac = mac();
    return Jce.call(
        "HMAC-SHA256 failed",
        () -> {
          mac.init(new SecretKeySpec(key, ALGORITHM));
          for (byte[] part : parts) {
            mac.update(part);
          }
          return mac.doFinal();
        });
  }

  private static Mac mac() {
    return Jce.lookup("Mac", ALGORITHM, () -> Mac.getInstance(ALGORITHM));
  }
}
