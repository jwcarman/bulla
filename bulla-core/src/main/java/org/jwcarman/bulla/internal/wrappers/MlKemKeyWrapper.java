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
package org.jwcarman.bulla.internal.wrappers;

import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import javax.crypto.KEM;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyAlgs;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.internal.crypto.Entropy;
import org.jwcarman.bulla.internal.crypto.Fingerprint;
import org.jwcarman.bulla.internal.crypto.Hkdf;
import org.jwcarman.bulla.internal.crypto.JcaHash;
import org.jwcarman.bulla.internal.crypto.MlKem;
import org.jwcarman.bulla.internal.engine.PrivateKeyHolders;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.format.Labels;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.Kwk;
import org.jwcarman.bulla.spi.NewKwk;
import org.jwcarman.bulla.spi.PrivateKeyHolder;
import org.jwcarman.bulla.spi.RecoveredKwk;
import org.jwcarman.bulla.spi.SuiteHash;

/**
 * The post-quantum {@code ML-KEM-768-SHA256}, {@code ML-KEM-1024-SHA256} and {@code
 * ML-KEM-1024-SHA384} key wrappers, built on the JDK's own ML-KEM. Use the nested {@link Kem768},
 * {@link Kem1024} and {@link Kem1024Sha384} classes.
 *
 * <p>Settings: {@code public-key}, the base64 raw FIPS 203 encapsulation key (1184 bytes for 768,
 * 1568 for 1024), and optionally {@code private-key}, the base64 PKCS#8 encoding the JDK produces
 * (the JDK accepts three forms: the default 86-byte seed-only form, the expanded form, and the
 * seed-plus-expanded "both" form; the expanded forms are checked when the key is first used, not on
 * import). In place of {@code private-key}, {@code private-key-ref} names a decapsulation key that
 * a {@link PrivateKeyHolder} holds, such as an AWS KMS ML-KEM key: only decapsulation happens
 * there, and the slots are the same. A key with neither is writer-only: it can seal but recovering
 * a KWK throws {@link KeyUnusableException}. Setting both, or any other setting, is refused at
 * startup, which also checks the private key against the public key by decapsulating once.
 *
 * <p>Each slot stores {@code kemct}, the KEM ciphertext (1088 / 1568 bytes). The KWK is {@code
 * HKDF-SHA256(ikm = sharedSecret, info = label(key1/mlkem) || str8(alg) || SHA-256(ekRaw) ||
 * bytes16(kemct))}; for {@code ML-KEM-1024-SHA384} both are SHA-384, as is its slot hash. ML-KEM
 * uses implicit rejection: a tampered {@code kemct} of the right length decapsulates to an
 * unrelated secret, so the failure surfaces later as a failed unwrap of the data key, not here. The
 * bind hash is not used.
 *
 * <p>Byte arrays this class handles (secrets, derived keys) are wiped after use. The JDK's {@code
 * SecretKey} and private key objects cannot be fully wiped and are left to the garbage collector.
 *
 * <p>Instances are stateless and thread-safe.
 */
public abstract sealed class MlKemKeyWrapper implements KeyWrapper {

  // JDK 25 probe findings (spec section 16), pinned by MlKemEncodingProbeTest:
  //  - PublicKey.getEncoded() is X.509 SubjectPublicKeyInfo: 1206 bytes for 768, 1590 for 1024.
  //  - The SPKI is a 22-byte prefix followed by the raw FIPS 203 key (1184 / 1568 bytes):
  //      768:  308204b2300b0609608648016503040402038204a100
  //      1024: 30820632300b06096086480165030404030382062100
  //  - KeyFactory(alg).generatePublic(X509EncodedKeySpec(prefix || raw)) round-trips exactly.
  //  - PrivateKey.getEncoded() is PKCS#8 and re-imports through
  //    KeyFactory.generatePrivate(PKCS8EncodedKeySpec) to an identical encoding. Three forms
  //    are accepted: seed-only (the default, 86 bytes), expanded (2428 bytes for 768, 3196 for
  //    1024; -Djdk.mlkem.pkcs8.encoding=expandedkey) and both (2498 bytes for 768).
  //  - An expanded-form key imports without verification; KEM.newDecapsulator then throws
  //    InvalidKeyException "Private key hash check failed" if its interior is corrupt.
  //  - Import does not range-check coefficients; KEM.newEncapsulator does (InvalidKeyException).
  //  - Decapsulating a wrong-length ciphertext throws DecapsulateException; a tampered
  //    ciphertext of the right length yields a different secret (implicit rejection).
  //  - A key of the other parameter set is rejected by the KeyFactory.
  //  - newEncapsulator(key, null, random) draws its 32 random bytes from the supplied
  //    SecureRandom in one nextBytes call, which makes encapsulation deterministic for tests.

  private static final String PUBLIC_KEY = "public-key";
  private static final String PRIVATE_KEY = "private-key";
  private static final String PRIVATE_KEY_REF = "private-key-ref";
  private static final Set<String> SETTINGS = Set.of(PUBLIC_KEY, PRIVATE_KEY, PRIVATE_KEY_REF);
  private static final String KEMCT = "kemct";
  private static final byte[] INFO = Labels.label("key1/mlkem");

  private final String alg;
  private final SuiteHash hash;

  /**
   * The hash of this suite's own KWK derivation and its key digest, as the id's suffix names it.
   */
  private final JcaHash kwkKdfHash;

  private final String parameterSet;
  private final byte[] spkiPrefix;
  private final int publicKeyLength;
  private final int ciphertextLength;
  private final Entropy entropy;
  private final PrivateKeyHolders held;

  private MlKemKeyWrapper(
      String alg,
      SuiteHash hash,
      JcaHash kwkKdfHash,
      String parameterSet,
      String spkiPrefixHex,
      int publicKeyLength,
      int ciphertextLength,
      Entropy entropy,
      PrivateKeyHolders held) {
    this.alg = alg;
    this.hash = hash;
    this.kwkKdfHash = kwkKdfHash;
    this.parameterSet = parameterSet;
    this.spkiPrefix = HexFormat.of().parseHex(spkiPrefixHex);
    this.publicKeyLength = publicKeyLength;
    this.ciphertextLength = ciphertextLength;
    this.entropy = entropy;
    this.held = held;
  }

  /** The {@code ML-KEM-768-SHA256} key wrapper. */
  public static final class Kem768 extends MlKemKeyWrapper {

    /** Creates a wrapper that draws randomness from the platform's secure random source. */
    public Kem768() {
      this(Entropy.secure());
    }

    /**
     * Creates a wrapper whose keys may name a held private key.
     *
     * @param held the holders a {@code private-key-ref} is looked up in
     */
    public Kem768(PrivateKeyHolders held) {
      this(Entropy.secure(), held);
    }

    Kem768(Entropy entropy) {
      this(entropy, PrivateKeyHolders.none());
    }

    private Kem768(Entropy entropy, PrivateKeyHolders held) {
      super(
          KeyAlgs.ML_KEM_768,
          SuiteHash.SHA_256,
          JcaHash.SHA_256,
          "ML-KEM-768",
          "308204b2300b0609608648016503040402038204a100",
          1184,
          1088,
          entropy,
          held);
    }
  }

  /** The {@code ML-KEM-1024-SHA256} key wrapper. */
  public static final class Kem1024 extends MlKemKeyWrapper {

    /** Creates a wrapper that draws randomness from the platform's secure random source. */
    public Kem1024() {
      this(Entropy.secure());
    }

    /**
     * Creates a wrapper whose keys may name a held private key.
     *
     * @param held the holders a {@code private-key-ref} is looked up in
     */
    public Kem1024(PrivateKeyHolders held) {
      this(Entropy.secure(), held);
    }

    Kem1024(Entropy entropy) {
      this(entropy, PrivateKeyHolders.none());
    }

    private Kem1024(Entropy entropy, PrivateKeyHolders held) {
      super(
          KeyAlgs.ML_KEM_1024,
          SuiteHash.SHA_256,
          JcaHash.SHA_256,
          "ML-KEM-1024",
          "30820632300b06096086480165030404030382062100",
          1568,
          1568,
          entropy,
          held);
    }
  }

  /** The {@code ML-KEM-1024-SHA384} key wrapper, the CNSA 2.0 key suite. */
  public static final class Kem1024Sha384 extends MlKemKeyWrapper {

    /** Creates a wrapper that draws randomness from the platform's secure random source. */
    public Kem1024Sha384() {
      this(Entropy.secure());
    }

    /**
     * Creates a wrapper whose keys may name a held private key.
     *
     * @param held the holders a {@code private-key-ref} is looked up in
     */
    public Kem1024Sha384(PrivateKeyHolders held) {
      this(Entropy.secure(), held);
    }

    Kem1024Sha384(Entropy entropy) {
      this(entropy, PrivateKeyHolders.none());
    }

    private Kem1024Sha384(Entropy entropy, PrivateKeyHolders held) {
      super(
          KeyAlgs.ML_KEM_1024_SHA384,
          SuiteHash.SHA_384,
          JcaHash.SHA_384,
          "ML-KEM-1024",
          "30820632300b06096086480165030404030382062100",
          1568,
          1568,
          entropy,
          held);
    }
  }

  @Override
  public final String alg() {
    return alg;
  }

  @Override
  public final SuiteHash hash() {
    return hash;
  }

  /**
   * {@inheritDoc}
   *
   * <p>True: anyone holding an ML-KEM public key can seal, so its keys require signatures unless
   * set otherwise.
   */
  @Override
  public final boolean sealsWithPublicKey() {
    return true;
  }

  /**
   * Looks up everything this wrapper uses itself: the JDK's ML-KEM key factory and {@link KEM} for
   * this parameter set, and the digest and HKDF of the KWK derivation.
   */
  @Override
  public final void checkAvailable() {
    MlKem.checkAvailable(parameterSet);
    kwkKdfHash.newDigest();
    Hkdf.checkAvailable(kwkKdfHash);
  }

  @Override
  public final NewKwk newKwk(KeyRef key, BindHash bind) {
    var ekRaw = key.settings().requireBase64(PUBLIC_KEY);
    var encapsulated = encapsulate(publicKey(ekRaw));
    var secret = encapsulated.key().getEncoded();
    var kemct = encapsulated.encapsulation();
    try {
      var kwk = deriveKwk(secret, ekRaw, kemct);
      return new NewKwk(kwk, Fields.of(Map.of(KEMCT, kemct)), Optional.empty());
    } finally {
      Arrays.fill(secret, (byte) 0);
      Arrays.fill(kemct, (byte) 0);
    }
  }

  @Override
  public final RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind) {
    validateFields(fields);
    if (!canOpen(key)) {
      throw new KeyUnusableException(
          key.name(), new IllegalStateException("no private key is configured"));
    }
    var ekRaw = key.settings().requireBase64(PUBLIC_KEY);
    var kemct = fields.require(KEMCT);
    var secret = decapsulate(key, kemct);
    try {
      return new RecoveredKwk(deriveKwk(secret, ekRaw, kemct), Optional.empty());
    } finally {
      Arrays.fill(secret, (byte) 0);
      Arrays.fill(kemct, (byte) 0);
    }
  }

  /**
   * {@inheritDoc}
   *
   * <p>Only with a {@code private-key} or a {@code private-key-ref}: a key with the public key
   * alone is writer-only.
   */
  @Override
  public final boolean canOpen(KeyRef key) {
    return privateSetting(key) != null;
  }

  /**
   * The {@code kid}, the public key's fingerprint, and {@code writer-only} without a private key.
   */
  @Override
  public final String describe(KeyRef key) {
    var text =
        "kid "
            + key.kid()
            + ", public-key "
            + Fingerprint.of(key.settings().requireBase64(PUBLIC_KEY));
    return canOpen(key) ? text : text + ", writer-only";
  }

  @Override
  public final void validate(KeyRef key) {
    for (var name : key.settings().names()) {
      if (!SETTINGS.contains(name)) {
        throw new BullaConfigurationException(
            "unknown setting for key " + key.name() + ": " + name);
      }
    }
    if (key.settings().names().containsAll(Set.of(PRIVATE_KEY, PRIVATE_KEY_REF))) {
      throw new BullaConfigurationException(
          "set " + PRIVATE_KEY + " or " + PRIVATE_KEY_REF + ", not both");
    }
    var ekRaw = key.settings().requireBase64(PUBLIC_KEY);
    var encapsulated = encapsulate(publicKey(ekRaw));
    var secret = encapsulated.key().getEncoded();
    var kemct = encapsulated.encapsulation();
    byte[] decapsulated = null;
    try {
      var setting = privateSetting(key);
      if (setting != null) {
        decapsulated = probe(key, kemct);
        if (!MessageDigest.isEqual(secret, decapsulated)) {
          throw new BullaConfigurationException(
              "key setting does not match the public key: " + setting);
        }
      }
    } finally {
      Arrays.fill(secret, (byte) 0);
      Arrays.fill(kemct, (byte) 0);
      if (decapsulated != null) {
        Arrays.fill(decapsulated, (byte) 0);
      }
    }
  }

  @Override
  public final void validateFields(Fields fields) {
    if (!Set.of(KEMCT).equals(fields.names()) || fields.require(KEMCT).length != ciphertextLength) {
      throw new EnvelopeOpenException();
    }
  }

  /** Derives the KWK from the KEM output; package-private so a known-answer test can pin it. */
  final Kwk deriveKwk(byte[] sharedSecret, byte[] ekRaw, byte[] kemct) {
    var info =
        new ByteWriter()
            .raw(INFO)
            .str8(alg)
            .raw(kwkKdfHash.digest(ekRaw))
            .bytes16(kemct)
            .toByteArray();
    var derived = Hkdf.derive(kwkKdfHash, sharedSecret, null, info, Kwk.LENGTH);
    try {
      return Kwk.of(derived);
    } finally {
      Arrays.fill(derived, (byte) 0);
    }
  }

  private PublicKey publicKey(byte[] ekRaw) {
    if (ekRaw.length != publicKeyLength) {
      throw new BullaConfigurationException(
          "key setting must decode to exactly " + publicKeyLength + " bytes: " + PUBLIC_KEY);
    }
    var spki = new byte[spkiPrefix.length + ekRaw.length];
    System.arraycopy(spkiPrefix, 0, spki, 0, spkiPrefix.length);
    System.arraycopy(ekRaw, 0, spki, spkiPrefix.length, ekRaw.length);
    return MlKem.publicKey(parameterSet, spki);
  }

  private PrivateKey privateKey(KeyRef key) {
    var pkcs8 = key.settings().requireBase64(PRIVATE_KEY);
    try {
      return MlKem.privateKey(parameterSet, pkcs8);
    } catch (InvalidKeySpecException _) {
      throw invalid(PRIVATE_KEY);
    } finally {
      Arrays.fill(pkcs8, (byte) 0);
    }
  }

  /** The setting that names the private key, or null for a writer-only key. */
  private static String privateSetting(KeyRef key) {
    if (key.settings().optional(PRIVATE_KEY).isPresent()) {
      return PRIVATE_KEY;
    }
    return key.settings().optional(PRIVATE_KEY_REF).isPresent() ? PRIVATE_KEY_REF : null;
  }

  /** Decapsulates at startup; a holder's failure there is a configuration error naming it. */
  private byte[] probe(KeyRef key, byte[] kemct) {
    if (key.settings().optional(PRIVATE_KEY_REF).isEmpty()) {
      return decapsulate(key, kemct);
    }
    try {
      return decapsulate(key, kemct);
    } catch (BullaConfigurationException e) {
      throw e;
    } catch (RuntimeException e) {
      throw PrivateKeyHolders.uncheckable("", e);
    }
  }

  private byte[] decapsulate(KeyRef key, byte[] kemct) {
    var ref = key.settings().optional(PRIVATE_KEY_REF);
    if (ref.isPresent()) {
      return held.holder(ref.get()).decapsulate(key.name(), ref.get(), kemct);
    }
    var privateKey = privateKey(key);
    try {
      return MlKem.decapsulate(parameterSet, privateKey, kemct);
    } catch (InvalidKeyException _) {
      throw invalid(PRIVATE_KEY);
    }
  }

  private KEM.Encapsulated encapsulate(PublicKey publicKey) {
    try {
      return MlKem.encapsulate(parameterSet, publicKey, entropy);
    } catch (InvalidKeyException _) {
      throw invalid(PUBLIC_KEY);
    }
  }

  private static BullaConfigurationException invalid(String setting) {
    return new BullaConfigurationException("key setting is not a valid ML-KEM key: " + setting);
  }
}
