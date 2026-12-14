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
package org.jwcarman.bulla.example.agility;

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
import java.util.Optional;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import javax.crypto.KeyGenerator;
import org.junit.jupiter.api.Assumptions;

/**
 * A throwaway SoftHSM2 token for the test JVM, made once on first use, holding the one HMAC key the
 * hsm key names. Copied and trimmed from bulla-pkcs11's test helper of the same name (the modules
 * publish no test-jars).
 *
 * <p>The library is {@code BULLA_PKCS11_LIBRARY}, else the first of the usual install paths that
 * exists. SoftHSM reads {@code SOFTHSM2_CONF} (set by the module's surefire configuration) when the
 * library is first loaded, so this writes that file, pointing at a new temporary token directory,
 * before anything loads the library; the user's own tokens are never touched. Without SoftHSM the
 * tests are skipped, except in CI ({@code CI=true}), where they fail.
 *
 * <p>The key is generated on the token, sensitive and non-extractable, as the example's container
 * does it: it never exists outside the token.
 */
final class SoftHsm {

  static final String PIN = "agility-test-pin-4711";
  static final String KEY_LABEL = "agility-kek";

  private static final String SO_PIN = "agility-test-so-pin-4711";
  private static final List<String> LIBRARIES =
      List.of(
          "/opt/homebrew/lib/softhsm/libsofthsm2.so",
          "/usr/lib/softhsm/libsofthsm2.so",
          "/usr/local/lib/softhsm/libsofthsm2.so");
  private static final Pattern REASSIGNED = Pattern.compile("reassigned to slot (\\d+)");

  private static SoftHsm token;

  final String library;
  final String slot;

  private SoftHsm(String library, String slot) {
    this.library = library;
    this.slot = slot;
  }

  /** The token, made on first call; skips the test when SoftHSM is absent outside CI. */
  static synchronized SoftHsm token() throws IOException, GeneralSecurityException {
    if (token == null) {
      token = create();
    }
    return token;
  }

  /** The properties the hsm key's placeholders read, as the example's container sets them. */
  List<String> arguments() {
    return List.of(
        "--BULLA_PKCS11_LIBRARY=" + library,
        "--BULLA_PKCS11_SLOT=" + slot,
        "--BULLA_PKCS11_PIN=" + PIN);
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
    var tokens = Files.createTempDirectory("agility-softhsm");
    Runtime.getRuntime().addShutdownHook(new Thread(() -> delete(tokens)));
    Files.writeString(
        Path.of(conf.get()),
        "directories.tokendir = " + tokens + "\nobjectstore.backend = file\nlog.level = ERROR\n",
        UTF_8);
    var hsm = new SoftHsm(library.get(), initToken());
    hsm.generateKey();
    return hsm;
  }

  private static String initToken() throws IOException {
    var process =
        new ProcessBuilder(
                "softhsm2-util",
                "--init-token",
                "--free",
                "--label",
                "agility-test",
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

  private void generateKey() throws IOException, GeneralSecurityException {
    Provider provider =
        Security.getProvider("SunPKCS11")
            .configure(
                "--name = AgilityTest\nlibrary = "
                    + library
                    + "\nslot = "
                    + slot
                    + "\nattributes(generate, CKO_SECRET_KEY, *) = {\n"
                    + "  CKA_SENSITIVE = true\n  CKA_EXTRACTABLE = false\n}\n");
    var store = KeyStore.getInstance("PKCS11", provider);
    store.load(null, PIN.toCharArray());
    var generator = KeyGenerator.getInstance("HmacSHA256", provider);
    generator.init(256);
    store.setEntry(KEY_LABEL, new KeyStore.SecretKeyEntry(generator.generateKey()), null);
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
