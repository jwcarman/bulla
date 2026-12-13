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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.KEM;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Pins the JDK ML-KEM encoding behaviour (spec section 16) that MlKemKeyWrapper relies on. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class MlKemEncodingProbeTest {

  private static final int PREFIX_LENGTH = 22;

  @ParameterizedTest
  @CsvSource({
    "ML-KEM-768, 1206, 1184, 308204b2300b0609608648016503040402038204a100",
    "ML-KEM-1024, 1590, 1568, 30820632300b06096086480165030404030382062100"
  })
  void raw_key_is_the_tail_of_the_spki_and_rebuilds_to_the_same_key(
      String alg, int spkiLength, int rawLength, String prefixHex)
      throws NoSuchAlgorithmException, InvalidKeySpecException {
    var pair = KeyPairGenerator.getInstance(alg).generateKeyPair();
    var spki = pair.getPublic().getEncoded();

    assertThat(pair.getPublic().getFormat()).isEqualTo("X.509");
    assertThat(spki).hasSize(spkiLength);
    assertThat(HexFormat.of().formatHex(spki, 0, PREFIX_LENGTH)).isEqualTo(prefixHex);
    assertThat(spki.length - PREFIX_LENGTH).isEqualTo(rawLength);

    var rebuilt = HexFormat.of().parseHex(prefixHex);
    var raw = Arrays.copyOfRange(spki, PREFIX_LENGTH, spki.length);
    var joined = new byte[spkiLength];
    System.arraycopy(rebuilt, 0, joined, 0, PREFIX_LENGTH);
    System.arraycopy(raw, 0, joined, PREFIX_LENGTH, rawLength);
    var key = KeyFactory.getInstance(alg).generatePublic(new X509EncodedKeySpec(joined));
    assertThat(key.getEncoded()).isEqualTo(spki);
  }

  @ParameterizedTest
  @CsvSource({"ML-KEM-768", "ML-KEM-1024"})
  void private_key_encoding_re_imports_to_the_same_encoding(String alg)
      throws NoSuchAlgorithmException, InvalidKeySpecException {
    var pair = KeyPairGenerator.getInstance(alg).generateKeyPair();
    var pkcs8 = pair.getPrivate().getEncoded();

    assertThat(pair.getPrivate().getFormat()).isEqualTo("PKCS#8");
    assertThat(pkcs8).hasSize(86);
    var imported = KeyFactory.getInstance(alg).generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
    assertThat(imported.getEncoded()).isEqualTo(pkcs8);
  }

  @ParameterizedTest
  @CsvSource({"ML-KEM-768, 1184", "ML-KEM-1024, 1568"})
  void import_does_not_range_check_coefficients_but_encapsulation_does(String alg, int rawLength)
      throws NoSuchAlgorithmException, InvalidKeySpecException {
    var pair = KeyPairGenerator.getInstance(alg).generateKeyPair();
    var spki = pair.getPublic().getEncoded();
    Arrays.fill(spki, PREFIX_LENGTH, PREFIX_LENGTH + rawLength, (byte) 0xFF);
    var key = KeyFactory.getInstance(alg).generatePublic(new X509EncodedKeySpec(spki));
    var kem = KEM.getInstance(alg);

    assertThatThrownBy(() -> kem.newEncapsulator(key))
        .isExactlyInstanceOf(InvalidKeyException.class);
  }
}
