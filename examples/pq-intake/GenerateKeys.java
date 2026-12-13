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
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Generates the example's two key pairs and splits them between the two applications, as the
 * property names Bulla binds, into intake.json and reader.json in the directory given. The init
 * step stores each file in its own OpenBao KV secret, which only that application's token can read.
 * compose.yaml runs it with the JDK's source launcher ({@code java GenerateKeys.java <dir>}).
 *
 * <ul>
 *   <li>The ML-KEM-768-SHA256 key pair: the intake gets the public key only, so it can seal and never
 *       open; the reader gets both halves.
 *   <li>The intake's ML-DSA-65 signer: the intake gets both halves, so it signs what it seals; the
 *       reader gets the public key only, so it can check the signature and never sign.
 * </ul>
 *
 * <p>Bulla takes raw public keys: the JDK's X.509 encoding of an ML-KEM or ML-DSA public key is a
 * 22-byte prefix followed by the raw key. An ML-DSA private key is the 32-byte seed at the end of
 * the JDK's seed-only PKCS#8 encoding; an ML-KEM private key is the PKCS#8 encoding itself. See
 * docs/backends/ml-kem.md.
 */
void main(String[] args) throws Exception {
  var b64 = Base64.getEncoder();
  KeyPair kem = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
  KeyPair dsa = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
  byte[] dsaSeed = dsa.getPrivate().getEncoded();
  String kemPublic = b64.encodeToString(raw(kem));
  String kemPrivate = b64.encodeToString(kem.getPrivate().getEncoded());
  String signerPublic = b64.encodeToString(raw(dsa));
  String signerPrivate =
      b64.encodeToString(Arrays.copyOfRange(dsaSeed, dsaSeed.length - 32, dsaSeed.length));

  Map<String, String> intake = new LinkedHashMap<>();
  intake.put("bulla.keys.submissions.public-key", kemPublic);
  intake.put("bulla.signers.intake.public-key", signerPublic);
  intake.put("bulla.signers.intake.private-key", signerPrivate);

  Map<String, String> reader = new LinkedHashMap<>();
  reader.put("bulla.keys.submissions.public-key", kemPublic);
  reader.put("bulla.keys.submissions.private-key", kemPrivate);
  reader.put("bulla.signers.intake.public-key", signerPublic);

  write(Path.of(args[0], "intake.json"), intake);
  write(Path.of(args[0], "reader.json"), reader);
}

void write(Path file, Map<String, String> secrets) throws Exception {
  String json =
      secrets.entrySet().stream()
          .map(e -> "  \"" + e.getKey() + "\": \"" + e.getValue() + "\"")
          .collect(Collectors.joining(",\n", "{\n", "\n}\n"));
  Files.writeString(file, json);
  System.out.println("Generated " + file.getFileName() + ": " + String.join(", ", secrets.keySet()));
}

/** The raw FIPS 203 / FIPS 204 public key: the JDK's X.509 encoding without its 22-byte prefix. */
byte[] raw(KeyPair pair) {
  byte[] spki = pair.getPublic().getEncoded();
  return Arrays.copyOfRange(spki, 22, spki.length);
}
