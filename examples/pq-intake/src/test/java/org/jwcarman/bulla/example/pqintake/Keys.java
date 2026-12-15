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
package org.jwcarman.bulla.example.pqintake;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.SignatureSchemes;

/** The keys GenerateKeys.java makes, and signers of the test's own for forgers. */
final class Keys {

  static final String KEM_PUBLIC = "bulla.keys.submissions.public-key";
  static final String KEM_PRIVATE = "bulla.keys.submissions.private-key";
  static final String SIGNER_PUBLIC = "intake-signer.public-key";
  static final String SIGNER_PRIVATE = "intake-signer.private-key";

  private static final Pattern ENTRY = Pattern.compile("\"([^\"]+)\": \"([^\"]+)\"");

  private Keys() {}

  /** Runs GenerateKeys.java with the JDK's source launcher, as compose.yaml does. */
  static void generate(Path directory) throws IOException, InterruptedException {
    Path java = Path.of(System.getProperty("java.home"), "bin", "java");
    var process =
        new ProcessBuilder(java.toString(), "GenerateKeys.java", directory.toString())
            .redirectErrorStream(true)
            .start();
    // Read it all, so the child never blocks on a full pipe, and show it only if the run fails.
    String output = new String(process.getInputStream().readAllBytes(), UTF_8);
    assertThat(process.waitFor()).as(output).isZero();
  }

  /** One of the generator's files: a flat JSON object of string values. */
  static Map<String, String> read(Path file) throws IOException {
    Map<String, String> values = new HashMap<>();
    Matcher entry = ENTRY.matcher(Files.readString(file, UTF_8));
    while (entry.find()) {
      values.put(entry.group(1), entry.group(2));
    }
    return values;
  }

  /** A fresh ML-DSA-65 signer that the reader has never heard of. */
  static Identity stranger(String sid) throws GeneralSecurityException {
    var pair = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
    byte[] spki = pair.getPublic().getEncoded();
    byte[] seed = pair.getPrivate().getEncoded();
    return Identity.of(
        "intake",
        IdentityKey.signing(
            sid,
            SignatureSchemes.ML_DSA_65,
            Arrays.copyOfRange(spki, 22, spki.length),
            Arrays.copyOfRange(seed, seed.length - 32, seed.length)));
  }
}
