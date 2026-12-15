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
package org.jwcarman.bulla.test;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;

/**
 * A Bulla for tests, with no configuration. Never use it in production code: its keys are random
 * and lost when the test ends. Add {@code bulla-test} at test scope only.
 *
 * <pre>{@code
 * TestBulla test = TestBulla.create();
 * Bulla bulla = test.bulla();
 * Envelope envelope = bulla.sealer(DIAGNOSIS).seal(ref, "flu");
 * assertThat(bulla.opener(DIAGNOSIS).open(ref, envelope).value()).isEqualTo("flu");
 * }</pre>
 *
 * <p>Each kit has its own random keys, so what one kit's {@link #bulla()} seals opens only in that
 * same kit. A {@code RefusedException} in a test usually means two kits are being mixed: seal and
 * open with the same one.
 */
public final class TestBulla {

  private static final String DEPLOYMENT = "test";
  private static final String CURRENT = "current";
  private static final String RETIRED = "retired";
  private static final int KEY_BYTES = 32;
  private static final SecureRandom RANDOM = new SecureRandom();

  private final RecordingStaleListener staleListener = new RecordingStaleListener();
  private final Bulla bulla;

  private TestBulla() {
    KeyConfig current = randomKey(CURRENT);
    KeyConfig retired = randomKey(RETIRED);
    this.bulla =
        Bulla.builder()
            .deployment(DEPLOYMENT)
            .key(current)
            .key(retired.withState(KeyState.DECRYPT_ONLY))
            .staleListener(staleListener)
            .build();
  }

  /**
   * Creates a kit with no signer: one random local key that seals, and stale reads recorded by
   * {@link #staleListener()}. It suits kinds that are {@code unsigned()} or name no writer; for
   * {@code writtenBy} kinds, use {@code signingAs}.
   *
   * @return a new kit with its own keys
   */
  public static TestBulla create() {
    return new TestBulla();
  }

  /**
   * The kit's Bulla: the same instance on every call.
   *
   * @return the Bulla
   */
  public Bulla bulla() {
    return bulla;
  }

  /**
   * The listener {@link #bulla()} reports stale reads and refresh leftovers to.
   *
   * @return the listener
   */
  public RecordingStaleListener staleListener() {
    return staleListener;
  }

  private static KeyConfig randomKey(String name) {
    byte[] secret = new byte[KEY_BYTES];
    RANDOM.nextBytes(secret);
    try {
      return KeyConfig.local(
          name, "test-" + UUID.randomUUID(), Base64.getEncoder().encodeToString(secret));
    } finally {
      Arrays.fill(secret, (byte) 0);
    }
  }
}
