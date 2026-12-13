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
package org.jwcarman.bulla.internal.engine;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.Sneaky;
import org.jwcarman.bulla.ToyCipher;
import org.jwcarman.bulla.internal.crypto.CheckedCipher;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.spi.AuthenticationException;
import org.jwcarman.bulla.spi.DataCipher;
import org.jwcarman.bulla.spi.SuiteHash;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class CipherSelfTestTest {

  /** One way for a cipher to be broken; each defeats exactly one self-test check. */
  enum Fault {
    SEAL_THROWS,
    SEAL_WRONG_LENGTH,
    OPEN_GARBLES,
    EMPTY_FAILS,
    IGNORES_FIRST_CIPHERTEXT_BYTE,
    IGNORES_LAST_TAG_BYTE,
    IGNORES_AAD,
    IGNORES_LAST_NONCE_BYTE,
    IGNORES_LEADING_NONCE_BYTES,
    OPEN_THROWS_UNDECLARED_CHECKED
  }

  /** A toy AEAD (SHA-256 mask and tag) that can be broken in one chosen way. */
  private record Faulty(Fault fault) implements DataCipher {

    private static final int TAG = 16;

    @Override
    public String id() {
      return "FAULTY";
    }

    @Override
    public SuiteHash hash() {

      return SuiteHash.SHA_256;
    }

    @Override
    public int keyLength() {
      return 32;
    }

    @Override
    public int nonceLength() {
      return fault == Fault.IGNORES_LEADING_NONCE_BYTES ? 24 : 12;
    }

    @Override
    public int tagLength() {
      return TAG;
    }

    @Override
    public byte[] seal(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) {
      if (fault == Fault.SEAL_THROWS) {
        throw new IllegalStateException("broken");
      }
      byte[] ct = mask(key, nonce, plaintext);
      byte[] out = new ByteWriter().raw(ct).raw(tag(key, nonce, aad, ct)).toByteArray();
      return fault == Fault.SEAL_WRONG_LENGTH ? Arrays.copyOf(out, out.length + 1) : out;
    }

    @Override
    public byte[] open(byte[] key, byte[] nonce, byte[] in, byte[] aad)
        throws AuthenticationException {
      if (fault == Fault.OPEN_THROWS_UNDECLARED_CHECKED) {
        Sneaky.raise(new GeneralSecurityException("hostile"));
      }
      byte[] ct = Arrays.copyOf(in, in.length - TAG);
      byte[] tag = Arrays.copyOfRange(in, ct.length, in.length);
      byte[] expected = tag(key, nonce, aad, ct);
      int compared = fault == Fault.IGNORES_LAST_TAG_BYTE ? TAG - 1 : TAG;
      if (!Arrays.equals(tag, 0, compared, expected, 0, compared)
          || (fault == Fault.EMPTY_FAILS && ct.length == 0)) {
        throw new AuthenticationException();
      }
      byte[] plain = mask(key, nonce, ct);
      if (fault == Fault.OPEN_GARBLES) {
        plain[0] ^= 1;
      }
      return plain;
    }

    private byte[] tag(byte[] key, byte[] nonce, byte[] aad, byte[] ct) {
      byte[] n = nonceUsed(nonce);
      byte[] a = fault == Fault.IGNORES_AAD ? new byte[0] : aad;
      byte[] c =
          fault == Fault.IGNORES_FIRST_CIPHERTEXT_BYTE && ct.length > 0
              ? Arrays.copyOfRange(ct, 1, ct.length)
              : ct;
      byte[] digest =
          sha256(new ByteWriter().raw(key).bytes16(n).bytes16(a).bytes16(c).toByteArray());
      return Arrays.copyOf(digest, TAG);
    }

    // A 24-byte nonce whose first 12 bytes are ignored models a cipher that, given core's padded
    // nonce, authenticates only the zero tail.
    private byte[] nonceUsed(byte[] nonce) {
      return switch (fault) {
        case IGNORES_LAST_NONCE_BYTE -> Arrays.copyOf(nonce, nonce.length - 1);
        case IGNORES_LEADING_NONCE_BYTES -> Arrays.copyOfRange(nonce, 12, nonce.length);
        default -> nonce;
      };
    }

    private static byte[] mask(byte[] key, byte[] nonce, byte[] in) {
      byte[] stream = sha256(new ByteWriter().raw(key).raw(nonce).toByteArray());
      byte[] out = new byte[in.length];
      for (int i = 0; i < in.length; i++) {
        out[i] = (byte) (in[i] ^ stream[i % stream.length]);
      }
      return out;
    }

    private static byte[] sha256(byte[] in) {
      try {
        return MessageDigest.getInstance("SHA-256").digest(in);
      } catch (NoSuchAlgorithmException e) {
        throw new IllegalStateException(e);
      }
    }
  }

  @Test
  void a_correct_cipher_passes() {
    var checked = new CheckedCipher(ToyCipher.wide("TOY"));

    assertThatCode(() -> CipherSelfTest.run(checked)).doesNotThrowAnyException();
  }

  @ParameterizedTest
  @EnumSource(Fault.class)
  void each_kind_of_broken_cipher_fails(Fault fault) {
    var checked = new CheckedCipher(new Faulty(fault));

    assertThatThrownBy(() -> CipherSelfTest.run(checked))
        .isExactlyInstanceOf(BullaConfigurationException.class)
        .hasMessage("data cipher FAULTY failed its startup self-test")
        .hasNoCause();
  }

  @Test
  void aad_ignoring_cipher_fails_the_self_test() {
    var checked = new CheckedCipher(ToyCipher.ignoringAad("LAX"));

    assertThatThrownBy(() -> CipherSelfTest.run(checked))
        .isExactlyInstanceOf(BullaConfigurationException.class)
        .hasMessage("data cipher LAX failed its startup self-test")
        .hasNoCause();
  }
}
