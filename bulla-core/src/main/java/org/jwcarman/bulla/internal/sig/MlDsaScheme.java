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
package org.jwcarman.bulla.internal.sig;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.SignatureSchemes;
import org.jwcarman.bulla.internal.crypto.Entropy;
import org.jwcarman.bulla.internal.crypto.EntropyRandom;
import org.jwcarman.bulla.internal.crypto.Jce;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.spi.SignatureScheme;

/**
 * The built-in pure ML-DSA (FIPS 204) signature schemes, with the empty context, over the JDK's
 * {@link Signature}.
 *
 * <p>Key encodings: the public key is the raw FIPS 204 encoding (1312, 1952 or 2592 bytes); the
 * private key is the 32-byte seed {@code ξ} from which FIPS 204 key generation derives the pair.
 *
 * <p>JDK 25 findings (pinned by {@code MlDsaSchemeTest}): the per-parameter-set {@link Signature}
 * name ({@code ML-DSA-65}) is used, so a key of another set is refused. The X.509 public key is a
 * fixed 22-byte prefix followed by the raw key, and the seed-only PKCS#8 private key a fixed
 * 22-byte prefix followed by the seed, so both are rebuilt by prefixing. Signing is hedged: it
 * draws 32 bytes from the {@link SecureRandom} given to {@code initSign}, which makes it
 * deterministic for a test {@link Entropy}. A signature of the wrong length makes {@code verify}
 * throw, which the verifier turns into {@code false}. The JDK does not range-check a public key on
 * import; a malformed one simply never verifies.
 */
public final class MlDsaScheme implements SignatureScheme {

  private static final int SEED_LENGTH = 32;

  private final String alg;
  private final int publicKeyLength;
  private final int signatureLength;
  private final byte[] spkiPrefix;
  private final byte[] pkcs8Prefix;
  private final SecureRandom random;

  private MlDsaScheme(
      String alg,
      int publicKeyLength,
      int signatureLength,
      String spkiPrefix,
      String pkcs8Prefix,
      Entropy entropy) {
    this.alg = alg;
    this.publicKeyLength = publicKeyLength;
    this.signatureLength = signatureLength;
    this.spkiPrefix = HexFormat.of().parseHex(spkiPrefix);
    this.pkcs8Prefix = HexFormat.of().parseHex(pkcs8Prefix);
    this.random = new EntropyRandom(entropy);
  }

  /** {@code ML-DSA-44}, signing with the platform's secure random source. */
  public static MlDsaScheme mlDsa44() {
    return mlDsa44(Entropy.secure());
  }

  /** {@code ML-DSA-65}, signing with the platform's secure random source. */
  public static MlDsaScheme mlDsa65() {
    return mlDsa65(Entropy.secure());
  }

  /** {@code ML-DSA-87}, signing with the platform's secure random source. */
  public static MlDsaScheme mlDsa87() {
    return mlDsa87(Entropy.secure());
  }

  /** Test seam only: a deterministic {@code entropy} must never reach production. */
  public static MlDsaScheme mlDsa44(Entropy entropy) {
    return new MlDsaScheme(
        SignatureSchemes.ML_DSA_44,
        1312,
        2420,
        "30820532300b06096086480165030403110382052100",
        "3034020100300b060960864801650304031104228020",
        entropy);
  }

  /** Test seam only: a deterministic {@code entropy} must never reach production. */
  public static MlDsaScheme mlDsa65(Entropy entropy) {
    return new MlDsaScheme(
        SignatureSchemes.ML_DSA_65,
        1952,
        3309,
        "308207b2300b0609608648016503040312038207a100",
        "3034020100300b060960864801650304031204228020",
        entropy);
  }

  /** Test seam only: a deterministic {@code entropy} must never reach production. */
  public static MlDsaScheme mlDsa87(Entropy entropy) {
    return new MlDsaScheme(
        SignatureSchemes.ML_DSA_87,
        2592,
        4627,
        "30820a32300b060960864801650304031303820a2100",
        "3034020100300b060960864801650304031304228020",
        entropy);
  }

  @Override
  public String alg() {
    return alg;
  }

  @Override
  public int maxSignatureLength() {
    return signatureLength;
  }

  /**
   * @param encodedPrivateKey the 32-byte seed
   * @throws BullaConfigurationException if it is not 32 bytes
   */
  @Override
  public Signer signer(byte[] encodedPrivateKey) {
    if (encodedPrivateKey.length != SEED_LENGTH) {
      throw new BullaConfigurationException(alg + " private key must be the 32-byte seed");
    }
    // Built in place rather than through a ByteWriter, so the one copy of the seed can be wiped.
    byte[] pkcs8 = Arrays.copyOf(pkcs8Prefix, pkcs8Prefix.length + SEED_LENGTH);
    System.arraycopy(encodedPrivateKey, 0, pkcs8, pkcs8Prefix.length, SEED_LENGTH);
    try {
      PrivateKey key =
          Jce.call(
              alg + " private key import failed",
              () -> keyFactory().generatePrivate(new PKCS8EncodedKeySpec(pkcs8)));
      return new MlDsaSigner(alg, key, random);
    } finally {
      Arrays.fill(pkcs8, (byte) 0);
    }
  }

  /**
   * @param encodedPublicKey the raw FIPS 204 public key
   * @throws BullaConfigurationException if it has the wrong length for this parameter set
   */
  @Override
  public Verifier verifier(byte[] encodedPublicKey) {
    if (encodedPublicKey.length != publicKeyLength) {
      throw new BullaConfigurationException(
          alg + " public key must be the raw " + publicKeyLength + "-byte encoding");
    }
    byte[] spki = new ByteWriter().raw(spkiPrefix).raw(encodedPublicKey).toByteArray();
    PublicKey key =
        Jce.call(
            alg + " public key import failed",
            () -> keyFactory().generatePublic(new X509EncodedKeySpec(spki)));
    return new MlDsaVerifier(alg, key);
  }

  /**
   * Looks up the key factory and the {@link Signature} of this parameter set, and nothing more.
   *
   * @throws BullaConfigurationException naming the service if no provider offers it
   */
  @Override
  public void checkAvailable() {
    keyFactory();
    signature(alg);
  }

  private KeyFactory keyFactory() {
    return Jce.lookup("KeyFactory", alg, () -> KeyFactory.getInstance(alg));
  }

  private static Signature signature(String alg) {
    return Jce.lookup("Signature", alg, () -> Signature.getInstance(alg));
  }

  @Override
  public String toString() {
    return alg;
  }

  private record MlDsaSigner(String alg, PrivateKey key, SecureRandom random) implements Signer {

    @Override
    public byte[] sign(byte[] message) {
      var signature = signature(alg);
      return Jce.call(
          alg + " signing failed",
          () -> {
            signature.initSign(key, random);
            signature.update(message);
            return signature.sign();
          });
    }

    @Override
    public String toString() {
      return "Signer[" + alg + "]";
    }
  }

  private record MlDsaVerifier(String alg, PublicKey key) implements Verifier {

    @Override
    public boolean verify(byte[] message, byte[] signature) {
      // The lookup stays outside the catch: a provider without ML-DSA is a configuration error,
      // not a signature that fails to verify.
      var verifier = signature(alg);
      try {
        verifier.initVerify(key);
        verifier.update(message);
        return verifier.verify(signature);
      } catch (GeneralSecurityException _) {
        return false;
      }
    }

    @Override
    public String toString() {
      return "Verifier[" + alg + "]";
    }
  }
}
