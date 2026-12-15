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

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import java.util.UUID;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.BullaBuilder;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.config.SignatureSchemes;
import org.jwcarman.bulla.refresh.StaleListener;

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
  // The JDK's X.509 encoding of an ML-DSA public key is a 22-byte prefix and the raw key. Its
  // default ("seed") PKCS#8 encoding of the private key is 54 bytes: a 20-byte prefix, then the
  // tag 0x80 and length 0x20 of the 32-byte seed Bulla takes.
  private static final String JDK_PROVIDER = "SUN";
  private static final int SPKI_PREFIX = 22;
  private static final int SEED_BYTES = 32;
  private static final int SEED_ONLY_PKCS8_BYTES = 54;
  private static final int SEED_TAG_AT = SEED_ONLY_PKCS8_BYTES - SEED_BYTES - 2;
  private static final byte SEED_TAG = (byte) 0x80;

  private final RecordingStaleListener staleListener = new RecordingStaleListener();
  private final Bulla bulla;
  private final Bulla retiredBulla;

  private TestBulla(Identity signer) {
    KeyConfig current = randomKey(CURRENT);
    KeyConfig retired = randomKey(RETIRED);
    this.bulla =
        withSigner(Bulla.builder(), signer)
            .deployment(DEPLOYMENT)
            .key(current)
            .key(retired.withState(KeyState.DECRYPT_ONLY))
            .staleListener(staleListener)
            .build();
    this.retiredBulla =
        withSigner(Bulla.builder(), signer)
            .deployment(DEPLOYMENT)
            .key(retired)
            .staleListener(StaleListener.ignore())
            .build();
  }

  /**
   * Creates a kit with no signer: one random local key that seals, and stale reads recorded by
   * {@link #staleListener()}. It suits kinds that are {@code unsigned()} or name no writer; for
   * {@code writtenBy} kinds, use {@link #signingAs(String)}.
   *
   * @return a new kit with its own keys
   */
  public static TestBulla create() {
    return new TestBulla(null);
  }

  /**
   * Creates a kit that signs as one identity, with a random in-memory {@code ML-DSA-65} key. The
   * identity is both a signer and the default signer, so kinds {@code writtenBy} it and kinds that
   * name no writer are signed, {@code unsigned()} kinds are not, and {@code endorse} works. A kind
   * written only by other identities is refused when its sealer is created, as in production.
   *
   * <pre>{@code
   * TestBulla test = TestBulla.signingAs("acme.api-svc");
   * Kind<UUID, String> notes = Kind.ofString("acme.note", UUID.class)
   *     .context("id", UUID::toString)
   *     .writtenBy("acme.api-svc");
   * Envelope envelope = test.bulla().sealer(notes).seal(id, "hello");
   * }</pre>
   *
   * @param identity the identity to sign as, as kinds name it in {@code writtenBy}
   * @return a new kit with its own keys
   * @throws NullPointerException if the identity is null
   */
  public static TestBulla signingAs(String identity) {
    Objects.requireNonNull(identity, "identity");
    return new TestBulla(randomSigner(identity));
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
   * Seals a value as it was sealed before a key rotation: under the kit's retired key, which {@link
   * #bulla()} holds decrypt-only. {@link #bulla()} opens it as {@code Stale}, with {@code
   * DECRYPT_ONLY_KEY} among the reasons, and its refresher replaces it with a current value, so
   * refresh sweeps and stale-read handling can be tested.
   *
   * <pre>{@code
   * Envelope old = test.sealStale(DIAGNOSIS, ref, "flu");
   * RefreshOutcome<Envelope> outcome = test.bulla().refresher(DIAGNOSIS).refresh(ref, old);
   * }</pre>
   *
   * <p>It signs as {@link #bulla()}'s sealer for the kind would.
   *
   * @param kind the kind
   * @param ref the reference
   * @param value the value
   * @param <R> the reference type
   * @param <V> the value type
   * @return the stale envelope
   */
  public <R, V> Envelope sealStale(Kind<R, V> kind, R ref, V value) {
    return retiredBulla.sealer(kind).seal(ref, value);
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

  private static BullaBuilder withSigner(BullaBuilder builder, Identity signer) {
    return signer == null ? builder : builder.signer(signer).sealSigner(signer.name());
  }

  private static Identity randomSigner(String identity) {
    KeyPair pair;
    try {
      pair =
          KeyPairGenerator.getInstance(SignatureSchemes.ML_DSA_65, JDK_PROVIDER).generateKeyPair();
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(
          "this JDK's " + JDK_PROVIDER + " provider has no " + SignatureSchemes.ML_DSA_65, e);
    }
    byte[] spki = pair.getPublic().getEncoded();
    byte[] pkcs8 = pair.getPrivate().getEncoded();
    byte[] seed;
    try {
      seed = seedOf(pkcs8);
    } finally {
      Arrays.fill(pkcs8, (byte) 0);
    }
    try {
      return Identity.of(
          identity,
          IdentityKey.signing(
              identity + "-test",
              SignatureSchemes.ML_DSA_65,
              Arrays.copyOfRange(spki, SPKI_PREFIX, spki.length),
              seed));
    } finally {
      Arrays.fill(seed, (byte) 0);
    }
  }

  /**
   * The 32-byte seed in the JDK's seed-only PKCS#8 encoding of an ML-DSA private key.
   *
   * @throws IllegalStateException if the encoding is another one
   */
  static byte[] seedOf(byte[] pkcs8) {
    if (pkcs8.length != SEED_ONLY_PKCS8_BYTES
        || pkcs8[SEED_TAG_AT] != SEED_TAG
        || pkcs8[SEED_TAG_AT + 1] != SEED_BYTES) {
      throw new IllegalStateException(
          "the JDK encoded the ML-DSA private key as "
              + pkcs8.length
              + " bytes, not the "
              + SEED_ONLY_PKCS8_BYTES
              + "-byte seed-only form; TestBulla.signingAs needs the JDK default: remove any"
              + " jdk.mldsa.pkcs8.encoding setting, or set it to seed");
    }
    return Arrays.copyOfRange(pkcs8, pkcs8.length - SEED_BYTES, pkcs8.length);
  }
}
