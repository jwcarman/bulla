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
import java.util.function.Supplier;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.pqc.crypto.hqc.HQCKEMExtractor;
import org.bouncycastle.pqc.crypto.hqc.HQCKEMGenerator;
import org.bouncycastle.pqc.crypto.hqc.HQCParameters;
import org.bouncycastle.pqc.crypto.hqc.HQCPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.hqc.HQCPublicKeyParameters;
import org.jwcarman.bulla.error.KeyUnusableException;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.NewKwk;
import org.jwcarman.bulla.spi.RecoveredKwk;
import org.jwcarman.bulla.spi.SuiteHash;

/**
 * The HQC key wrappers: HQC-KEM, NIST's code-based backup KEM, as the HQC team's specification of
 * 2026-10-12 (version 5.1) defines it, on Bouncy Castle's lightweight {@code
 * org.bouncycastle.pqc.crypto.hqc}. The ids end in {@code 20261012}, the date of the specification
 * whose known-answer tests Bouncy Castle passes; envelopes under them stay readable under that
 * specification's rules. Each parameter set is a nested class, so that {@code ServiceLoader} can
 * construct it.
 *
 * <p><b>Provisional.</b> HQC is not yet a standard: NIST is writing it up as FIPS 207. Bouncy
 * Castle 1.87 already broke HQC's byte format once on the way there, moving to the 2026-10-12
 * specification, which is why the ids pin the specification's date; FIPS 207 is expected to change
 * the bytes again, as FIPS 203 did from Kyber, so expect to rewrap. The bytes of these ids never
 * change, so their envelopes always open. When FIPS 207 is final, a new id for the final standard
 * is added: if its bytes match, it is an alias and nothing needs rewrapping; if not, move with
 * {@code rewrap}. The draft ids keep opening for a transition period and are removed only with
 * notice.
 *
 * <p>They work like the ML-KEM wrappers. Settings: {@code public-key}, the base64 HQC encapsulation
 * key as Bouncy Castle encodes it ({@code ek_KEM}: 2241, 4514 or 7237 bytes), and optionally {@code
 * private-key}, the base64 32-byte decapsulation key, which is the seed {@code seed_KEM} (the only
 * form of the specification; the expanded key is derived from it on each open, as the v5.1.0
 * reference code and its known-answer tests fix it, which differs from the specification's text by
 * one byte absorbed during seed expansion). A key with no {@code private-key} is writer-only: it
 * can seal, but recovering a KWK throws {@link KeyUnusableException}. Anyone with the public key
 * can seal, so the keys require signatures by default. Any other setting is refused at startup.
 *
 * <p>Each slot stores {@code kemct}, the HQC ciphertext (4433, 8978 or 14421 bytes). The KWK is
 * {@code HKDF-SHA256(ikm = sharedSecret, info = label(key1/hqc) || str8(alg) || SHA-256(pk) ||
 * bytes16(kemct))}, with no salt, laid out as for ML-KEM. A tampered {@code kemct} decapsulates to
 * an unrelated secret (implicit rejection), so the open fails later, at the data key's unwrap. The
 * bind hash is not used.
 *
 * <p>Byte arrays this class handles (seeds, secrets, derived keys) are wiped after use; Bouncy
 * Castle's key objects are left to the garbage collector. Instances are thread-safe.
 */
public class HqcKeyWrapper implements KeyWrapper {

  private static final String PUBLIC_KEY = Kems.PUBLIC_KEY;
  private static final String PRIVATE_KEY = Kems.PRIVATE_KEY;
  private static final String KEMCT = Kems.KEMCT;
  private static final String LABEL = "bulla/key1/hqc";
  private static final int PRIVATE_KEY_LENGTH = 32;

  /** The fixed seed of the startup known-answer check. */
  private static final int KNOWN_ANSWER_SEED_LENGTH = 32;

  /** The hash of the KWK derivation and its key digest, as the ids' suffix names it. */
  private static final Supplier<Digest> KWK_KDF_HASH = SHA256Digest::new;

  private final String alg;
  private final HQCParameters parameters;
  private final String knownAnswer;
  private final SecureRandom random;

  private HqcKeyWrapper(
      String alg, HQCParameters parameters, String knownAnswer, SecureRandom random) {
    this.alg = alg;
    this.parameters = parameters;
    this.knownAnswer = knownAnswer;
    this.random = random;
  }

  private HqcKeyWrapper(String alg, HQCParameters parameters, String knownAnswer) {
    this(alg, parameters, knownAnswer, new SecureRandom());
  }

  /** Test seam: the same parameter set, drawing encapsulation's randomness from {@code random}. */
  HqcKeyWrapper withRandom(SecureRandom random) {
    return new HqcKeyWrapper(alg, parameters, knownAnswer, random);
  }

  @Override
  public final String alg() {
    return alg;
  }

  @Override
  public final SuiteHash hash() {
    return SuiteHash.SHA_256;
  }

  /**
   * {@inheritDoc}
   *
   * <p>True: anyone holding an HQC public key can seal, so its keys require signatures unless set
   * otherwise.
   */
  @Override
  public final boolean sealsWithPublicKey() {
    return true;
  }

  /**
   * {@inheritDoc}
   *
   * <p>A known-answer check: the public key Bouncy Castle derives from an all-zero seed must be the
   * one Bouncy Castle 1.87 derives. Earlier versions make other HQC bytes of the same lengths, so
   * without this check a writer-only key would seal envelopes no reader can open.
   */
  @Override
  public final void checkAvailable() {
    Kems.requireBouncyCastle(
        () ->
            new HQCPrivateKeyParameters(parameters, new byte[KNOWN_ANSWER_SEED_LENGTH])
                .getPublicKeyParameters()
                .getEncoded(),
        knownAnswer);
  }

  @Override
  public final NewKwk newKwk(KeyRef key, BindHash bind) {
    var pk = publicKey(key);
    var encapsulated =
        new HQCKEMGenerator(random)
            .generateEncapsulated(new HQCPublicKeyParameters(parameters, pk));
    var secret = encapsulated.getSecret();
    var kemct = encapsulated.getEncapsulation();
    try {
      return new NewKwk(
          Kems.deriveKwk(KWK_KDF_HASH, LABEL, alg, secret, pk, kemct),
          Fields.of(Map.of(KEMCT, kemct)),
          Optional.empty());
    } finally {
      Arrays.fill(secret, (byte) 0);
    }
  }

  @Override
  public final RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind) {
    validateFields(fields);
    if (!canOpen(key)) {
      throw new KeyUnusableException(
          key.name(), new IllegalStateException("no private key is configured"));
    }
    var pk = publicKey(key);
    var kemct = fields.require(KEMCT);
    var secret = new HQCKEMExtractor(privateKey(key)).extractSecret(kemct);
    try {
      return new RecoveredKwk(
          Kems.deriveKwk(KWK_KDF_HASH, LABEL, alg, secret, pk, kemct), Optional.empty());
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
  public final boolean canOpen(KeyRef key) {
    return key.settings().optional(PRIVATE_KEY).isPresent();
  }

  /**
   * The {@code kid}, the public key's fingerprint, and {@code writer-only} without a private key.
   */
  @Override
  public final String describe(KeyRef key) {
    return Kems.describe(key, canOpen(key));
  }

  /**
   * Refuses unknown settings, keys of the wrong length for the parameter set, and a private key
   * whose public key is not {@code public-key}. HQC defines no check of a public key's bytes.
   */
  @Override
  public final void validate(KeyRef key) {
    Kems.refuseUnknownSettings(key, Kems.SETTINGS);
    var pk = publicKey(key);
    if (canOpen(key)
        && !MessageDigest.isEqual(pk, privateKey(key).getPublicKeyParameters().getEncoded())) {
      throw Kems.mismatchedPrivateKey();
    }
  }

  @Override
  public final void validateFields(Fields fields) {
    Kems.requireKemct(fields, parameters.getEncapsulationLength());
  }

  private byte[] publicKey(KeyRef key) {
    return Kems.exactly(
        key.settings().requireBase64(PUBLIC_KEY), parameters.getPublicKeyBytes(), PUBLIC_KEY);
  }

  private HQCPrivateKeyParameters privateKey(KeyRef key) {
    var seed =
        Kems.exactly(key.settings().requireBase64(PRIVATE_KEY), PRIVATE_KEY_LENGTH, PRIVATE_KEY);
    try {
      return new HQCPrivateKeyParameters(parameters, seed);
    } finally {
      Arrays.fill(seed, (byte) 0);
    }
  }

  /** {@code HQC-128-20261012-SHA256}: NIST category 1; 2241-byte public keys. */
  public static final class Hqc128 extends HqcKeyWrapper {

    /** The id. */
    public static final String ALG_ID = "HQC-128-20261012-SHA256";

    /** Creates the wrapper. */
    public Hqc128() {
      super(
          ALG_ID,
          HQCParameters.hqc128,
          "ad771b6749d788fb0dd219dc7cbd2f342ee6d44012bde67ad08e904a5c181d14");
    }
  }

  /** {@code HQC-192-20261012-SHA256}: NIST category 3; 4514-byte public keys. */
  public static final class Hqc192 extends HqcKeyWrapper {

    /** The id. */
    public static final String ALG_ID = "HQC-192-20261012-SHA256";

    /** Creates the wrapper. */
    public Hqc192() {
      super(
          ALG_ID,
          HQCParameters.hqc192,
          "a30eb98eefdd1193fd760d34a8763731eec54a9fd32b6563feefcae0c3545594");
    }
  }

  /** {@code HQC-256-20261012-SHA256}: NIST category 5; 7237-byte public keys. */
  public static final class Hqc256 extends HqcKeyWrapper {

    /** The id. */
    public static final String ALG_ID = "HQC-256-20261012-SHA256";

    /** Creates the wrapper. */
    public Hqc256() {
      super(
          ALG_ID,
          HQCParameters.hqc256,
          "b40605a50832b11697e40c721e2efb826e3400013e0891829a900b99e9f920f1");
    }
  }
}
