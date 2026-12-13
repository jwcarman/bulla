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

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Generates the vault profile's keys and writes them, as the property names Bulla binds, to a JSON
 * file that openbao-init.sh stores in OpenBao KV. compose.yaml runs it with the JDK's source
 * launcher ({@code java GenerateVaultSecrets.java <file>}), so nothing needs building first.
 *
 * <p>Bulla takes raw public keys: the JDK's X.509 encoding of an ML-KEM or ML-DSA public key is a
 * 22-byte prefix followed by the raw key. An ML-DSA private key is the 32-byte seed at the end of
 * the JDK's seed-only PKCS#8 encoding; an ML-KEM private key is the PKCS#8 encoding itself. See
 * docs/backends/ml-kem.md.
 */
void main(String[] args) throws Exception {
  var b64 = Base64.getEncoder();
  var random = new SecureRandom();

  byte[] secret = new byte[32];
  random.nextBytes(secret);
  KeyPair kem = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
  KeyPair dsa = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
  byte[] dsaSeed = dsa.getPrivate().getEncoded();

  Map<String, String> secrets = new LinkedHashMap<>();
  secrets.put("bulla.keys.main.secret", b64.encodeToString(secret));
  secrets.put("bulla.keys.kem.public-key", b64.encodeToString(raw(kem)));
  secrets.put("bulla.keys.kem.private-key", b64.encodeToString(kem.getPrivate().getEncoded()));
  secrets.put("bulla.signers.app.public-key", b64.encodeToString(raw(dsa)));
  secrets.put(
      "bulla.signers.app.private-key",
      b64.encodeToString(Arrays.copyOfRange(dsaSeed, dsaSeed.length - 32, dsaSeed.length)));

  String json =
      secrets.entrySet().stream()
          .map(e -> "  \"" + e.getKey() + "\": \"" + e.getValue() + "\"")
          .collect(Collectors.joining(",\n", "{\n", "\n}\n"));
  Files.writeString(Path.of(args[0]), json);
  System.out.println("Generated " + String.join(", ", secrets.keySet()));
}

/** The raw FIPS 203 / FIPS 204 public key: the JDK's X.509 encoding without its 22-byte prefix. */
byte[] raw(KeyPair pair) {
  byte[] spki = pair.getPublic().getEncoded();
  return Arrays.copyOfRange(spki, 22, spki.length);
}
