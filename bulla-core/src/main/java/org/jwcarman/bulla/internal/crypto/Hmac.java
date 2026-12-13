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

/** HMAC over a {@link SuiteHash}. */
public final class Hmac {

  private Hmac() {}

  /**
   * Looks up HMAC over {@code hash}, and nothing more: a startup check.
   *
   * @throws BullaConfigurationException if no provider offers it
   */
  public static void checkAvailable(SuiteHash hash) {
    mac(hash);
  }

  /**
   * Returns HMAC over {@code hash} of the concatenation of {@code parts} under {@code key}.
   *
   * @throws BullaConfigurationException if no provider offers it
   */
  public static byte[] mac(SuiteHash hash, byte[] key, byte[]... parts) {
    Mac mac = mac(hash);
    return Jce.call(
        hash.macAlgorithm() + " failed",
        () -> {
          mac.init(new SecretKeySpec(key, hash.macAlgorithm()));
          for (byte[] part : parts) {
            mac.update(part);
          }
          return mac.doFinal();
        });
  }

  private static Mac mac(SuiteHash hash) {
    String algorithm = hash.macAlgorithm();
    return Jce.lookup("Mac", algorithm, () -> Mac.getInstance(algorithm));
  }
}
