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

import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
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
import org.jwcarman.bulla.spi.Kwk;
import org.jwcarman.bulla.spi.NewKwk;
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
 * key (the seed). A key with no {@code private-key} is writer-only: it can seal, but recovering a
 * KWK throws {@link KeyUnusableException}. Anyone with the public key can seal, so the keys require
 * signatures by default. Any other setting is refused at startup.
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
  public static final String ALG = "X-WING-DRAFT-11-SHA256";

  private static final String PUBLIC_KEY = "public-key";
  private static final String PRIVATE_KEY = "private-key";
  private static final String KEMCT = "kemct";
  private static final String LABEL = "bulla/key1/xwing";
  private static final int PUBLIC_KEY_LENGTH = 1216;
  private static final int PRIVATE_KEY_LENGTH = 32;
  private static final int CIPHERTEXT_LENGTH = 1120;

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
    return ALG;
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

  @Override
  public NewKwk newKwk(KeyRef key, BindHash bind) {
    var pk = publicKey(key);
    var encapsulated = new XWingKEMGenerator(random).generateEncapsulated(publicKey(pk));
    var secret = encapsulated.getSecret();
    var kemct = encapsulated.getEncapsulation();
    try {
      return new NewKwk(
          deriveKwk(secret, pk, kemct), Fields.of(Map.of(KEMCT, kemct)), Optional.empty());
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
    byte[] secret;
    try {
      secret = new XWingKEMExtractor(privateKey(key)).extractSecret(kemct);
    } catch (IllegalStateException _) {
      // Bouncy Castle refuses an X25519 agreement that comes out all zero.
      throw new EnvelopeOpenException();
    }
    try {
      return new RecoveredKwk(deriveKwk(secret, pk, kemct), Optional.empty());
    } finally {
      Arrays.fill(secret, (byte) 0);
    }
  }

  /**
   * {@inheritDoc}
   *
   * <p>Only with a {@code private-key}: a key with the public key alone is writer-only.
   */
  @Override
  public boolean canOpen(KeyRef key) {
    return key.settings().optional(PRIVATE_KEY).isPresent();
  }

  /**
   * The {@code kid}, the public key's fingerprint, and {@code writer-only} without a private key.
   */
  @Override
  public String describe(KeyRef key) {
    var hex = HexFormat.of().formatHex(digest(key.settings().requireBase64(PUBLIC_KEY)));
    var text =
        "kid "
            + key.kid()
            + ", public-key sha256:"
            + hex.substring(0, 8)
            + "\u2026"
            + hex.substring(hex.length() - 4);
    return canOpen(key) ? text : text + ", writer-only";
  }

  /**
   * Refuses unknown settings, keys of the wrong length, a public key that fails ML-KEM's modulus
   * check or cannot encapsulate, and a private key whose public key is not {@code public-key}.
   */
  @Override
  public void validate(KeyRef key) {
    for (var name : key.settings().names()) {
      if (!PUBLIC_KEY.equals(name) && !PRIVATE_KEY.equals(name)) {
        throw new BullaConfigurationException(
            "unknown setting for key " + key.name() + ": " + name);
      }
    }
    var pk = publicKey(key);
    try {
      new XWingKEMGenerator(new SecureRandom()).generateEncapsulated(publicKey(pk));
    } catch (IllegalStateException _) {
      throw invalid(PUBLIC_KEY);
    }
    if (canOpen(key)
        && !MessageDigest.isEqual(pk, privateKey(key).getPublicKeyParameters().getEncoded())) {
      throw new BullaConfigurationException(
          "key setting does not match the public key: " + PRIVATE_KEY);
    }
  }

  @Override
  public void validateFields(Fields fields) {
    if (!Set.of(KEMCT).equals(fields.names())
        || fields.require(KEMCT).length != CIPHERTEXT_LENGTH) {
      throw new EnvelopeOpenException();
    }
  }

  private static Kwk deriveKwk(byte[] sharedSecret, byte[] pk, byte[] kemct) {
    var info = new ByteArrayOutputStream();
    str8(info, LABEL);
    str8(info, ALG);
    info.writeBytes(digest(pk));
    info.write(kemct.length >> 8);
    info.write(kemct.length);
    info.writeBytes(kemct);
    var hkdf = new HKDFBytesGenerator(KWK_KDF_HASH.get());
    hkdf.init(new HKDFParameters(sharedSecret, null, info.toByteArray()));
    var derived = new byte[Kwk.LENGTH];
    hkdf.generateBytes(derived, 0, derived.length);
    try {
      return Kwk.of(derived);
    } finally {
      Arrays.fill(derived, (byte) 0);
    }
  }

  private static void str8(ByteArrayOutputStream out, String text) {
    var bytes = text.getBytes(UTF_8);
    out.write(bytes.length);
    out.writeBytes(bytes);
  }

  private static byte[] digest(byte[] bytes) {
    var digest = KWK_KDF_HASH.get();
    digest.update(bytes, 0, bytes.length);
    var out = new byte[digest.getDigestSize()];
    digest.doFinal(out, 0);
    return out;
  }

  private static byte[] publicKey(KeyRef key) {
    return exactly(key.settings().requireBase64(PUBLIC_KEY), PUBLIC_KEY_LENGTH, PUBLIC_KEY);
  }

  private static XWingPublicKeyParameters publicKey(byte[] pk) {
    try {
      return new XWingPublicKeyParameters(pk);
    } catch (IllegalArgumentException _) {
      throw invalid(PUBLIC_KEY);
    }
  }

  private static XWingPrivateKeyParameters privateKey(KeyRef key) {
    var seed = exactly(key.settings().requireBase64(PRIVATE_KEY), PRIVATE_KEY_LENGTH, PRIVATE_KEY);
    try {
      return new XWingPrivateKeyParameters(seed);
    } finally {
      Arrays.fill(seed, (byte) 0);
    }
  }

  private static byte[] exactly(byte[] bytes, int length, String setting) {
    if (bytes.length != length) {
      Arrays.fill(bytes, (byte) 0);
      throw new BullaConfigurationException(
          "key setting must decode to exactly " + length + " bytes: " + setting);
    }
    return bytes;
  }

  private static BullaConfigurationException invalid(String setting) {
    return new BullaConfigurationException("key setting is not a valid X-Wing key: " + setting);
  }
}
