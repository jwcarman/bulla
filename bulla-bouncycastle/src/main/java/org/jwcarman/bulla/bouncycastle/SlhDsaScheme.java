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

import java.security.SecureRandom;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.SLHDSASigner;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.spi.SignatureScheme;

/**
 * The pure SLH-DSA (FIPS 205) signature schemes, with the empty context, on Bouncy Castle's
 * lightweight {@link SLHDSASigner}. Hash-based, so the most conservative post-quantum choice, at
 * the cost of large signatures and slow signing. Each parameter set is a nested class, so that
 * {@code ServiceLoader} can construct it.
 *
 * <p>Key encodings are FIPS 205's raw ones: the public key is {@code PK.seed || PK.root} ({@code
 * 2n} bytes: 32, 48 or 64) and the private key {@code SK.seed || SK.prf || PK.seed || PK.root}
 * ({@code 4n} bytes: 64, 96 or 128). Signing is hedged: {@code opt_rand} comes from a {@link
 * SecureRandom}.
 */
public class SlhDsaScheme implements SignatureScheme {

  private final String alg;
  private final SLHDSAParameters parameters;
  private final int signatureLength;
  private final SecureRandom random;

  SlhDsaScheme(String alg, SLHDSAParameters parameters, int signatureLength, SecureRandom random) {
    this.alg = alg;
    this.parameters = parameters;
    this.signatureLength = signatureLength;
    this.random = random;
  }

  private SlhDsaScheme(String alg, SLHDSAParameters parameters, int signatureLength) {
    this(alg, parameters, signatureLength, new SecureRandom());
  }

  /**
   * Test seam only: the same parameter set, signing deterministically ({@code opt_rand} = PK.seed).
   */
  SlhDsaScheme deterministic() {
    return new SlhDsaScheme(alg, parameters, signatureLength, null);
  }

  @Override
  public final String alg() {
    return alg;
  }

  @Override
  public final int maxSignatureLength() {
    return signatureLength;
  }

  /**
   * @param encodedPrivateKey the raw FIPS 205 private key, {@code 4n} bytes
   * @throws BullaConfigurationException if it has the wrong length for this parameter set
   */
  @Override
  public final Signer signer(byte[] encodedPrivateKey) {
    int length = 4 * parameters.getN();
    if (encodedPrivateKey.length != length) {
      throw new BullaConfigurationException(
          alg + " private key must be the raw " + length + "-byte encoding");
    }
    var key = new SLHDSAPrivateKeyParameters(parameters, encodedPrivateKey);
    CipherParameters signing = random == null ? key : new ParametersWithRandom(key, random);
    return new SlhDsaSigner(alg, signing);
  }

  /**
   * @param encodedPublicKey the raw FIPS 205 public key, {@code 2n} bytes
   * @throws BullaConfigurationException if it has the wrong length for this parameter set
   */
  @Override
  public final Verifier verifier(byte[] encodedPublicKey) {
    int length = 2 * parameters.getN();
    if (encodedPublicKey.length != length) {
      throw new BullaConfigurationException(
          alg + " public key must be the raw " + length + "-byte encoding");
    }
    return new SlhDsaVerifier(alg, new SLHDSAPublicKeyParameters(parameters, encodedPublicKey));
  }

  @Override
  public final String toString() {
    return alg;
  }

  private record SlhDsaSigner(String alg, CipherParameters key) implements Signer {

    @Override
    public byte[] sign(byte[] message) {
      var signer = new SLHDSASigner();
      signer.init(true, key);
      return signer.generateSignature(message);
    }

    @Override
    public String toString() {
      return "Signer[" + alg + "]";
    }
  }

  private record SlhDsaVerifier(String alg, SLHDSAPublicKeyParameters key) implements Verifier {

    @Override
    public boolean verify(byte[] message, byte[] signature) {
      var verifier = new SLHDSASigner();
      verifier.init(false, key);
      return verifier.verifySignature(message, signature);
    }

    @Override
    public String toString() {
      return "Verifier[" + alg + "]";
    }
  }

  /** {@code SLH-DSA-SHA2-128s}: 7856-byte signatures; small signatures, slow signing. */
  public static final class Sha2Small128 extends SlhDsaScheme {

    /** The id. */
    public static final String ALG_ID = "SLH-DSA-SHA2-128s";

    /** Creates the scheme. */
    public Sha2Small128() {
      super(ALG_ID, SLHDSAParameters.sha2_128s, 7856);
    }
  }

  /** {@code SLH-DSA-SHA2-128f}: 17088-byte signatures; fast signing, larger signatures. */
  public static final class Sha2Fast128 extends SlhDsaScheme {

    /** The id. */
    public static final String ALG_ID = "SLH-DSA-SHA2-128f";

    /** Creates the scheme. */
    public Sha2Fast128() {
      super(ALG_ID, SLHDSAParameters.sha2_128f, 17088);
    }
  }

  /** {@code SLH-DSA-SHA2-192s}: 16224-byte signatures; small signatures, slow signing. */
  public static final class Sha2Small192 extends SlhDsaScheme {

    /** The id. */
    public static final String ALG_ID = "SLH-DSA-SHA2-192s";

    /** Creates the scheme. */
    public Sha2Small192() {
      super(ALG_ID, SLHDSAParameters.sha2_192s, 16224);
    }
  }

  /** {@code SLH-DSA-SHA2-192f}: 35664-byte signatures; fast signing, larger signatures. */
  public static final class Sha2Fast192 extends SlhDsaScheme {

    /** The id. */
    public static final String ALG_ID = "SLH-DSA-SHA2-192f";

    /** Creates the scheme. */
    public Sha2Fast192() {
      super(ALG_ID, SLHDSAParameters.sha2_192f, 35664);
    }
  }

  /** {@code SLH-DSA-SHA2-256s}: 29792-byte signatures; small signatures, slow signing. */
  public static final class Sha2Small256 extends SlhDsaScheme {

    /** The id. */
    public static final String ALG_ID = "SLH-DSA-SHA2-256s";

    /** Creates the scheme. */
    public Sha2Small256() {
      super(ALG_ID, SLHDSAParameters.sha2_256s, 29792);
    }
  }

  /** {@code SLH-DSA-SHA2-256f}: 49856-byte signatures; fast signing, larger signatures. */
  public static final class Sha2Fast256 extends SlhDsaScheme {

    /** The id. */
    public static final String ALG_ID = "SLH-DSA-SHA2-256f";

    /** Creates the scheme. */
    public Sha2Fast256() {
      super(ALG_ID, SLHDSAParameters.sha2_256f, 49856);
    }
  }

  /** {@code SLH-DSA-SHAKE-128s}: 7856-byte signatures; small signatures, slow signing. */
  public static final class ShakeSmall128 extends SlhDsaScheme {

    /** The id. */
    public static final String ALG_ID = "SLH-DSA-SHAKE-128s";

    /** Creates the scheme. */
    public ShakeSmall128() {
      super(ALG_ID, SLHDSAParameters.shake_128s, 7856);
    }
  }

  /** {@code SLH-DSA-SHAKE-128f}: 17088-byte signatures; fast signing, larger signatures. */
  public static final class ShakeFast128 extends SlhDsaScheme {

    /** The id. */
    public static final String ALG_ID = "SLH-DSA-SHAKE-128f";

    /** Creates the scheme. */
    public ShakeFast128() {
      super(ALG_ID, SLHDSAParameters.shake_128f, 17088);
    }
  }

  /** {@code SLH-DSA-SHAKE-192s}: 16224-byte signatures; small signatures, slow signing. */
  public static final class ShakeSmall192 extends SlhDsaScheme {

    /** The id. */
    public static final String ALG_ID = "SLH-DSA-SHAKE-192s";

    /** Creates the scheme. */
    public ShakeSmall192() {
      super(ALG_ID, SLHDSAParameters.shake_192s, 16224);
    }
  }

  /** {@code SLH-DSA-SHAKE-192f}: 35664-byte signatures; fast signing, larger signatures. */
  public static final class ShakeFast192 extends SlhDsaScheme {

    /** The id. */
    public static final String ALG_ID = "SLH-DSA-SHAKE-192f";

    /** Creates the scheme. */
    public ShakeFast192() {
      super(ALG_ID, SLHDSAParameters.shake_192f, 35664);
    }
  }

  /** {@code SLH-DSA-SHAKE-256s}: 29792-byte signatures; small signatures, slow signing. */
  public static final class ShakeSmall256 extends SlhDsaScheme {

    /** The id. */
    public static final String ALG_ID = "SLH-DSA-SHAKE-256s";

    /** Creates the scheme. */
    public ShakeSmall256() {
      super(ALG_ID, SLHDSAParameters.shake_256s, 29792);
    }
  }

  /** {@code SLH-DSA-SHAKE-256f}: 49856-byte signatures; fast signing, larger signatures. */
  public static final class ShakeFast256 extends SlhDsaScheme {

    /** The id. */
    public static final String ALG_ID = "SLH-DSA-SHAKE-256f";

    /** Creates the scheme. */
    public ShakeFast256() {
      super(ALG_ID, SLHDSAParameters.shake_256f, 49856);
    }
  }
}
