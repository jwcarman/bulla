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
package org.jwcarman.bulla.bouncycastle;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor;
import org.bouncycastle.pqc.crypto.xwing.XWingKEMGenerator;
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.xwing.XWingPublicKeyParameters;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.NewKwk;
import org.jwcarman.bulla.spi.PrivateKeyHolder;
import org.jwcarman.bulla.spi.RecoveredKwk;
import org.jwcarman.bulla.spi.SuiteHash;

/**
 * The {@code X-WING-DRAFT-11-SHA256} key wrapper: X-Wing, the hybrid of ML-KEM-768 and X25519, as
 * draft-connolly-cfrg-xwing-kem-11 specifies it, on Bouncy Castle's lightweight {@code
 * org.bouncycastle.pqc.crypto.xwing}. The id names the draft revision whose test vectors Bouncy
 * Castle passes; envelopes under it stay readable under that revision's rules. A key stays safe
 * while either ML-KEM-768 or X25519 holds.
 *
 * <p><b>Provisional.</b> X-Wing is still an Internet-Draft. The bytes of {@code
 * X-WING-DRAFT-11-SHA256} never change, so its envelopes always open. When the RFC is final, a new
 * id for the final standard is added: if its bytes match, it is an alias and nothing needs
 * rewrapping; if not, move with {@code rewrap}. The draft id keeps opening for a transition period
 * and is removed only with notice.
 *
 * <p>It works like the ML-KEM wrappers. Settings: {@code public-key}, the base64 1216-byte X-Wing
 * encapsulation key, and optionally {@code private-key}, the base64 32-byte X-Wing decapsulation
 * key (the seed). In place of {@code private-key}, {@code private-key-ref} names a decapsulation
 * key that a {@link PrivateKeyHolder} holds, such as a Cloud KMS {@code KEM_XWING} key version:
 * only decapsulation happens there, sealing still needs only the public key, and the slots are the
 * same. A key with neither is writer-only: it can seal, but recovering a KWK throws {@link
 * KeyUnusableException}. Anyone with the public key can seal, so the keys require signatures by
 * default. Setting both, or any other setting, is refused at startup, which also checks a held key
 * against the public key by decapsulating once.
 *
 * <p>Each slot stores {@code kemct}, the 1120-byte X-Wing ciphertext. The KWK is {@code
 * HKDF-SHA256(ikm = sharedSecret, info = label(key1/xwing) || str8(alg) || SHA-256(pk) ||
 * bytes16(kemct))}, with no salt, laid out as for ML-KEM. A tampered ML-KEM part decapsulates to an
 * unrelated secret (implicit rejection), so the open fails later, at the data key's unwrap; an
 * X25519 part that gives an all-zero secret is refused here. The bind hash is not used.
 *
 * <p>Byte arrays this class handles (seeds, secrets, derived keys) are wiped after use; Bouncy
 * Castle's key objects are left to the garbage collector. Instances are thread-safe.
 */
public final class XWingKeyWrapper implements KeyWrapper {

  /** The id. */
  public static final String ALG_ID = "X-WING-DRAFT-11-SHA256";

  private static final String PUBLIC_KEY = Kems.PUBLIC_KEY;
  private static final String PRIVATE_KEY = Kems.PRIVATE_KEY;
  private static final String PRIVATE_KEY_REF = "private-key-ref";
  private static final String KEMCT = Kems.KEMCT;
  private static final Set<String> SETTINGS = Set.of(PUBLIC_KEY, PRIVATE_KEY, PRIVATE_KEY_REF);
  private static final String LABEL = "bulla/key1/xwing";
  private static final int PUBLIC_KEY_LENGTH = 1216;
  private static final int PRIVATE_KEY_LENGTH = 32;
  private static final int CIPHERTEXT_LENGTH = 1120;

  /** SHA-256 of the public key of the all-zero seed, as Bouncy Castle 1.87 derives it. */
  private static final String KNOWN_ANSWER =
      "3bb0b003f553f49f38bab31546b7f4fdd323c74cbf4aaf97d9703ede4e83eff7";

  /** The hash of the KWK derivation and its key digest, as the id's suffix names it. */
  private static final Supplier<Digest> KWK_KDF_HASH = SHA256Digest::new;

  private final SecureRandom random;

  /** Creates a wrapper that draws randomness from a {@link SecureRandom}. */
  public XWingKeyWrapper() {
    this(new SecureRandom());
  }

  /** Test seam: encapsulation draws its 64 bytes from {@code random}. */
  XWingKeyWrapper(SecureRandom random) {
    this.random = random;
  }

  @Override
  public String alg() {
    return ALG_ID;
  }

  @Override
  public SuiteHash hash() {
    return SuiteHash.SHA_256;
  }

  /**
   * {@inheritDoc}
   *
   * <p>True: anyone holding an X-Wing public key can seal, so its keys require signatures unless
   * set otherwise.
   */
  @Override
  public boolean sealsWithPublicKey() {
    return true;
  }

  /**
   * {@inheritDoc}
   *
   * <p>A known-answer check: the public key Bouncy Castle derives from an all-zero seed must be the
   * one Bouncy Castle 1.87 derives. Bouncy Castle 1.86 lacks a method this wrapper calls.
   */
  @Override
  public void checkAvailable() {
    Kems.requireBouncyCastle(
        () ->
            new XWingPrivateKeyParameters(new byte[PRIVATE_KEY_LENGTH])
                .getPublicKeyParameters()
                .getEncoded(),
        KNOWN_ANSWER);
  }

  @Override
  public NewKwk newKwk(KeyRef key, BindHash bind) {
    var pk = publicKey(key);
    var encapsulated = new XWingKEMGenerator(random).generateEncapsulated(publicKey(pk));
    var secret = encapsulated.getSecret();
    var kemct = encapsulated.getEncapsulation();
    try {
      return new NewKwk(
          Kems.deriveKwk(KWK_KDF_HASH, LABEL, ALG_ID, secret, pk, kemct),
          Fields.of(Map.of(KEMCT, kemct)),
          Optional.empty());
    } finally {
      Arrays.fill(secret, (byte) 0);
    }
  }

  @Override
  public RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind) {
    validateFields(fields);
    if (!canOpen(key)) {
      throw new KeyUnusableException(
          key.name(), new IllegalStateException("no private key is configured"));
    }
    var pk = publicKey(key);
    var kemct = fields.require(KEMCT);
    var secret = decapsulate(key, kemct);
    try {
      return new RecoveredKwk(
          Kems.deriveKwk(KWK_KDF_HASH, LABEL, ALG_ID, secret, pk, kemct), Optional.empty());
    } finally {
      Arrays.fill(secret, (byte) 0);
    }
  }

  /**
   * {@inheritDoc}
   *
   * <p>Only with a {@code private-key} or a {@code private-key-ref}: a key with the public key
   * alone is writer-only.
   */
  @Override
  public boolean canOpen(KeyRef key) {
    return key.settings().optional(PRIVATE_KEY).isPresent() || isHeld(key);
  }

  /**
   * The {@code kid}, the public key's fingerprint, and {@code writer-only} without a private key.
   */
  @Override
  public String describe(KeyRef key) {
    return Kems.describe(key, canOpen(key));
  }

  /**
   * Refuses unknown settings, both private key settings, keys of the wrong length, a public key
   * that fails ML-KEM's modulus check or cannot encapsulate, a private key whose public key is not
   * {@code public-key}, and a held key that does not decapsulate what the public key sealed.
   */
  @Override
  public void validate(KeyRef key) {
    Kems.refuseUnknownSettings(key, SETTINGS);
    if (key.settings().names().containsAll(Set.of(PRIVATE_KEY, PRIVATE_KEY_REF))) {
      throw new BullaConfigurationException(
          "set " + PRIVATE_KEY + " or " + PRIVATE_KEY_REF + ", not both");
    }
    var pk = publicKey(key);
    SecretWithEncapsulation probe;
    try {
      probe = new XWingKEMGenerator(new SecureRandom()).generateEncapsulated(publicKey(pk));
    } catch (IllegalStateException _) {
      throw invalid(PUBLIC_KEY);
    }
    var secret = probe.getSecret();
    try {
      if (isHeld(key)) {
        PrivateKeyHolder.checkHeld(key, probe.getEncapsulation(), secret);
      } else if (key.settings().optional(PRIVATE_KEY).isPresent()
          && !MessageDigest.isEqual(pk, privateKey(key).getPublicKeyParameters().getEncoded())) {
        throw Kems.mismatchedPrivateKey();
      }
    } finally {
      Arrays.fill(secret, (byte) 0);
    }
  }

  @Override
  public void validateFields(Fields fields) {
    Kems.requireKemct(fields, CIPHERTEXT_LENGTH);
  }

  private static boolean isHeld(KeyRef key) {
    return key.settings().optional(PRIVATE_KEY_REF).isPresent();
  }

  private static byte[] decapsulate(KeyRef key, byte[] kemct) {
    if (isHeld(key)) {
      return PrivateKeyHolder.decapsulateHeld(key, kemct);
    }
    try {
      return new XWingKEMExtractor(privateKey(key)).extractSecret(kemct);
    } catch (IllegalStateException _) {
      // Bouncy Castle refuses an X25519 agreement that comes out all zero.
      throw new EnvelopeOpenException();
    }
  }

  private static byte[] publicKey(KeyRef key) {
    return Kems.exactly(key.settings().requireBase64(PUBLIC_KEY), PUBLIC_KEY_LENGTH, PUBLIC_KEY);
  }

  private static XWingPublicKeyParameters publicKey(byte[] pk) {
    try {
      return new XWingPublicKeyParameters(pk);
    } catch (IllegalArgumentException _) {
      throw invalid(PUBLIC_KEY);
    }
  }

  private static XWingPrivateKeyParameters privateKey(KeyRef key) {
    var seed =
        Kems.exactly(key.settings().requireBase64(PRIVATE_KEY), PRIVATE_KEY_LENGTH, PRIVATE_KEY);
    try {
      return new XWingPrivateKeyParameters(seed);
    } finally {
      Arrays.fill(seed, (byte) 0);
    }
  }

  private static BullaConfigurationException invalid(String setting) {
    return new BullaConfigurationException("key setting is not a valid X-Wing key: " + setting);
  }
}
