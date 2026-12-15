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
package org.jwcarman.bulla.pkcs11;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.Provider;
import java.security.Security;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Assumptions;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.spi.KeySettings;

/**
 * A throwaway SoftHSM2 token for the test JVM, made once on first use.
 *
 * <p>The library is {@code BULLA_PKCS11_LIBRARY}, else the first of the usual install paths that
 * exists. SoftHSM reads {@code SOFTHSM2_CONF} (set by the module's surefire configuration) when the
 * library is first loaded, so this writes that file, pointing at a new temporary token directory,
 * before anything loads the library; the user's own tokens are never touched. Without SoftHSM the
 * tests are skipped, except in CI ({@code CI=true}), where they fail.
 *
 * <p>The keys are generated on the token through the provider, sensitive and non-extractable, so
 * they never exist outside it. The one exception is {@link #KAT_KEY}, imported from known bytes so
 * the known-answer test can compute the same KDF without the token.
 */
final class SoftHsm {

  static final String ALG = "PKCS11-SP800-108-HMAC-SHA256";
  static final String ALG_384 = "PKCS11-SP800-108-HMAC-SHA384";
  static final String PIN = "bulla-test-pin-4711";
  static final String KEY = "bulla-hmac";
  static final String OTHER_KEY = "bulla-hmac-other";
  static final String AES_KEY = "bulla-aes";
  static final String KAT_KEY = "bulla-kat";
  static final String KEY_384 = "bulla-hmac-384";
  static final String KAT_KEY_384 = "bulla-kat-384";

  /** The known-answer test's key: the bytes 0x00 to 0x1f. */
  static final byte[] KAT_KEY_BYTES = range(0x00);

  /**
   * The SHA-384 known-answer test's key: the bytes 0x00 to 0x2f. SoftHSM refuses an HMAC-SHA384 key
   * shorter than the 48-byte hash ({@code CKR_KEY_SIZE_RANGE}).
   */
  static final byte[] KAT_KEY_384_BYTES = range(0x00, 48);

  private static final String SO_PIN = "bulla-test-so-pin-4711";
  private static final List<String> LIBRARIES =
      List.of(
          "/opt/homebrew/lib/softhsm/libsofthsm2.so",
          "/usr/lib/softhsm/libsofthsm2.so",
          "/usr/local/lib/softhsm/libsofthsm2.so");
  private static final Pattern REASSIGNED = Pattern.compile("reassigned to slot (\\d+)");

  private static SoftHsm token;

  final String library;
  final String slot;

  /**
   * A second token that no test ever logs in to. PKCS#11 login state belongs to the process, not to
   * a session or provider, so a wrong pin is only refused on a token not already logged in.
   */
  final String pinTestSlot;

  private SoftHsm(String library, String slot, String pinTestSlot) {
    this.library = library;
    this.slot = slot;
    this.pinTestSlot = pinTestSlot;
  }

  /** The token, made on first call; skips the test when SoftHSM is absent outside CI. */
  static synchronized SoftHsm token() throws IOException, GeneralSecurityException {
    if (token == null) {
      token = create();
    }
    return token;
  }

  /** 32 bytes counting up from {@code first}. */
  static byte[] range(int first) {
    return range(first, 32);
  }

  /** {@code length} bytes counting up from {@code first}. */
  static byte[] range(int first, int length) {
    var bytes = new byte[length];
    for (int i = 0; i < bytes.length; i++) {
      bytes[i] = (byte) (first + i);
    }
    return bytes;
  }

  Map<String, String> settings(String keyLabel, String pin) {
    return settings(slot, keyLabel, pin);
  }

  Map<String, String> settings(String slot, String keyLabel, String pin) {
    return Map.of("library", library, "slot", slot, "key-label", keyLabel, "pin", pin);
  }

  KeyConfig config(String name, String keyLabel, String pin) {
    return config(name, slot, keyLabel, pin);
  }

  KeyConfig config(String name, String slot, String keyLabel, String pin) {
    return new KeyConfig(
        name,
        ALG,
        name + "-kid",
        KeyState.ACTIVE,
        Optional.empty(),
        List.of(),
        KeySettings.of(settings(slot, keyLabel, pin)));
  }

  KeyConfig config(String name) {
    return config(name, KEY, PIN);
  }

  private static SoftHsm create() throws IOException, GeneralSecurityException {
    var library =
        Optional.ofNullable(System.getenv("BULLA_PKCS11_LIBRARY"))
            .or(() -> LIBRARIES.stream().filter(path -> Files.exists(Path.of(path))).findFirst());
    var conf = Optional.ofNullable(System.getenv("SOFTHSM2_CONF"));
    if (library.isEmpty() || conf.isEmpty()) {
      var reason =
          "SoftHSM2 not found: install softhsm2 or set BULLA_PKCS11_LIBRARY, and run through"
              + " Maven, which sets SOFTHSM2_CONF";
      if ("true".equals(System.getenv("CI"))) {
        throw new AssertionError(reason + ". The PKCS#11 tests are required in CI.");
      }
      Assumptions.abort(reason);
    }
    var tokens = Files.createTempDirectory("bulla-softhsm");
    Runtime.getRuntime().addShutdownHook(new Thread(() -> delete(tokens)));
    Files.writeString(
        Path.of(conf.get()),
        "directories.tokendir = " + tokens + "\nobjectstore.backend = file\nlog.level = ERROR\n",
        UTF_8);
    var hsm = new SoftHsm(library.get(), initToken("bulla-test"), initToken("bulla-pin-test"));
    hsm.generateKeys();
    return hsm;
  }

  private static String initToken(String label) throws IOException {
    var process =
        new ProcessBuilder(
                "softhsm2-util",
                "--init-token",
                "--free",
                "--label",
                label,
                "--pin",
                PIN,
                "--so-pin",
                SO_PIN)
            .redirectErrorStream(true)
            .start();
    var output = new String(process.getInputStream().readAllBytes(), UTF_8);
    var slot = REASSIGNED.matcher(output);
    if (!slot.find()) {
      throw new IOException("softhsm2-util --init-token failed: " + output);
    }
    return slot.group(1);
  }

  private void generateKeys() throws IOException, GeneralSecurityException {
    Provider provider =
        Security.getProvider("SunPKCS11")
            .configure(
                "--name = BullaTest\nlibrary = "
                    + library
                    + "\nslot = "
                    + slot
                    + "\nattributes(generate, CKO_SECRET_KEY, *) = {\n"
                    + "  CKA_SENSITIVE = true\n  CKA_EXTRACTABLE = false\n}\n");
    var store = KeyStore.getInstance("PKCS11", provider);
    store.load(null, PIN.toCharArray());
    store.setEntry(KEY, entry(generate(provider, "HmacSHA256")), null);
    store.setEntry(OTHER_KEY, entry(generate(provider, "HmacSHA256")), null);
    store.setEntry(AES_KEY, entry(generate(provider, "AES")), null);
    store.setEntry(KAT_KEY, entry(new SecretKeySpec(KAT_KEY_BYTES, "HmacSHA256")), null);
    store.setEntry(KEY_384, entry(generate(provider, "HmacSHA384", 384)), null);
    store.setEntry(KAT_KEY_384, entry(new SecretKeySpec(KAT_KEY_384_BYTES, "HmacSHA384")), null);
  }

  private static SecretKey generate(Provider provider, String algorithm)
      throws GeneralSecurityException {
    return generate(provider, algorithm, 256);
  }

  private static SecretKey generate(Provider provider, String algorithm, int bits)
      throws GeneralSecurityException {
    var generator = KeyGenerator.getInstance(algorithm, provider);
    generator.init(bits);
    return generator.generateKey();
  }

  private static KeyStore.SecretKeyEntry entry(SecretKey key) {
    return new KeyStore.SecretKeyEntry(key);
  }

  private static void delete(Path tokens) {
    try (Stream<Path> paths = Files.walk(tokens)) {
      paths.sorted(Comparator.reverseOrder()).forEach(SoftHsm::deleteQuietly);
    } catch (IOException _) {
      // A temporary directory: the OS cleans up what this misses.
    }
  }

  private static void deleteQuietly(Path path) {
    try {
      Files.deleteIfExists(path);
    } catch (IOException _) {
      // As above.
    }
  }
}
