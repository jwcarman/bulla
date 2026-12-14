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
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Set;
import java.util.function.Supplier;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.Kwk;

/**
 * What this module's KEM key wrappers share: their settings ({@code public-key} and optional {@code
 * private-key}), their one field ({@code kemct}), the KWK derivation laid out as for ML-KEM, and
 * {@code describe}.
 */
final class Kems {

  static final String PUBLIC_KEY = "public-key";
  static final String PRIVATE_KEY = "private-key";
  static final String KEMCT = "kemct";

  /** The settings every key of this module's KEM key wrappers may have. */
  static final Set<String> SETTINGS = Set.of(PUBLIC_KEY, PRIVATE_KEY);

  private Kems() {}

  /**
   * The startup check that Bouncy Castle is a version whose bytes the ids name: {@code
   * knownAnswer}, a public key derived from a fixed seed, must have the SHA-256 digest {@code
   * sha256Hex}. An older Bouncy Castle (1.86, which some BOMs still manage) lacks a method the
   * wrappers call, refuses the seed, or makes other bytes of the same length: HQC's bytes changed
   * in 1.87.
   *
   * @throws BullaConfigurationException naming the Bouncy Castle version needed
   */
  static void requireBouncyCastle(Supplier<byte[]> knownAnswer, String sha256Hex) {
    byte[] answer;
    try {
      answer = knownAnswer.get();
    } catch (LinkageError | RuntimeException _) {
      // 1.86 lacks X-Wing's method and refuses HQC's 32-byte seed.
      throw olderBouncyCastle();
    }
    if (!HexFormat.of().formatHex(digest(SHA256Digest::new, answer)).equals(sha256Hex)) {
      throw olderBouncyCastle();
    }
  }

  private static BullaConfigurationException olderBouncyCastle() {
    return new BullaConfigurationException("needs bcprov-jdk18on 1.87 or later");
  }

  /** Refuses any setting not in {@code known}. */
  static void refuseUnknownSettings(KeyRef key, Set<String> known) {
    for (var name : key.settings().names()) {
      if (!known.contains(name)) {
        throw new BullaConfigurationException(
            "unknown setting for key " + key.name() + ": " + name);
      }
    }
  }

  /** Refuses, generically, anything but exactly one {@code kemct} of {@code length} bytes. */
  static void requireKemct(Fields fields, int length) {
    if (!Set.of(KEMCT).equals(fields.names()) || fields.require(KEMCT).length != length) {
      throw new EnvelopeOpenException();
    }
  }

  /**
   * The {@code kid}, the public key's SHA-256 fingerprint, and {@code writer-only} when the key
   * cannot open.
   */
  static String describe(KeyRef key, boolean canOpen) {
    var hex =
        HexFormat.of()
            .formatHex(digest(SHA256Digest::new, key.settings().requireBase64(PUBLIC_KEY)));
    var text =
        "kid "
            + key.kid()
            + ", public-key sha256:"
            + hex.substring(0, 8)
            + "\u2026"
            + hex.substring(hex.length() - 4);
    return canOpen ? text : text + ", writer-only";
  }

  /**
   * {@code HKDF(ikm = sharedSecret, info = str8(label) || str8(alg) || H(pk) || bytes16(kemct))}
   * with no salt, {@code H} and the HKDF hash both {@code hash}.
   */
  static Kwk deriveKwk(
      Supplier<Digest> hash,
      String label,
      String alg,
      byte[] sharedSecret,
      byte[] pk,
      byte[] kemct) {
    var info = new ByteArrayOutputStream();
    str8(info, label);
    str8(info, alg);
    info.writeBytes(digest(hash, pk));
    info.write(kemct.length >> 8);
    info.write(kemct.length);
    info.writeBytes(kemct);
    var hkdf = new HKDFBytesGenerator(hash.get());
    hkdf.init(new HKDFParameters(sharedSecret, null, info.toByteArray()));
    var derived = new byte[Kwk.LENGTH];
    hkdf.generateBytes(derived, 0, derived.length);
    try {
      return Kwk.of(derived);
    } finally {
      Arrays.fill(derived, (byte) 0);
    }
  }

  /** Returns {@code bytes} if it has {@code length} bytes; otherwise wipes it and refuses. */
  static byte[] exactly(byte[] bytes, int length, String setting) {
    if (bytes.length != length) {
      Arrays.fill(bytes, (byte) 0);
      throw new BullaConfigurationException(
          "key setting must decode to exactly " + length + " bytes: " + setting);
    }
    return bytes;
  }

  /** Refuses a private key whose public key is not {@code public-key}. */
  static BullaConfigurationException mismatchedPrivateKey() {
    return new BullaConfigurationException(
        "key setting does not match the public key: " + PRIVATE_KEY);
  }

  private static void str8(ByteArrayOutputStream out, String text) {
    var bytes = text.getBytes(UTF_8);
    out.write(bytes.length);
    out.writeBytes(bytes);
  }

  private static byte[] digest(Supplier<Digest> hash, byte[] bytes) {
    var digest = hash.get();
    digest.update(bytes, 0, bytes.length);
    var out = new byte[digest.getDigestSize()];
    digest.doFinal(out, 0);
    return out;
  }
}
