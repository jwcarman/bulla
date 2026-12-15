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
package org.jwcarman.bulla.example;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import org.jwcarman.bulla.BullaBuilder;
import org.jwcarman.bulla.autoconfigure.BullaBuilderCustomizer;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.config.SignatureSchemes;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * The demo profile's keys, generated in memory at every start and never written down or logged: a
 * local master key, an ML-KEM-768 key pair and an ML-DSA-65 signer. Every envelope gets a slot for
 * each key (a classical and a post-quantum one; either opens it) and is signed. Everything sealed
 * with them is unreadable once the process ends. {@code application-demo.yml} names the sealing
 * keys and the signer.
 */
@Component
@Profile("demo")
class DemoKeys implements BullaBuilderCustomizer {

  static final String MAIN_KID = "demo-main";
  static final String KEM_KID = "demo-kem";
  static final String SID = "demo-app";

  /** The JDK's X.509 encoding of an ML-KEM or ML-DSA public key: this prefix, then the raw key. */
  private static final int SPKI_PREFIX = 22;

  /** An ML-DSA private key is the 32-byte seed at the end of the JDK's seed-only PKCS#8. */
  private static final int SEED_LENGTH = 32;

  private static final SecureRandom RANDOM = new SecureRandom();

  private final KeyConfig main;
  private final KeyConfig kem;
  private final Identity signer;

  DemoKeys() throws GeneralSecurityException {
    var base64 = Base64.getEncoder();
    byte[] secret = new byte[32];
    RANDOM.nextBytes(secret);
    main =
        KeyConfig.local("main", MAIN_KID, base64.encodeToString(secret))
            .withSignatures(SignaturePolicy.REQUIRED);

    KeyPair kemPair = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
    kem =
        KeyConfig.mlKem(
            "kem",
            KeyAlgs.ML_KEM_768,
            KEM_KID,
            base64.encodeToString(raw(kemPair)),
            base64.encodeToString(kemPair.getPrivate().getEncoded()));

    KeyPair dsaPair = KeyPairGenerator.getInstance(SignatureSchemes.ML_DSA_65).generateKeyPair();
    byte[] pkcs8 = dsaPair.getPrivate().getEncoded();
    signer =
        Identity.of(
            "app",
            IdentityKey.signing(
                SID,
                SignatureSchemes.ML_DSA_65,
                raw(dsaPair),
                Arrays.copyOfRange(pkcs8, pkcs8.length - SEED_LENGTH, pkcs8.length)));
  }

  /** The raw FIPS 203 / FIPS 204 public key. */
  private static byte[] raw(KeyPair pair) {
    byte[] spki = pair.getPublic().getEncoded();
    return Arrays.copyOfRange(spki, SPKI_PREFIX, spki.length);
  }

  @Override
  public void customize(BullaBuilder builder) {
    builder.key(main).key(kem).signer(signer);
  }

  KeyConfig main() {
    return main;
  }

  KeyConfig kem() {
    return kem;
  }

  Identity signer() {
    return signer;
  }
}
