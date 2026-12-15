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

import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.BullaBuilder;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.spi.KeySettings;

/** This module's open vectors, in the format of docs/format/vectors.md. */
final class Vectors {

  static final String SLH_DSA = "aes256gcm-local-signed-slhdsa-sha2-128s-attached";
  static final String X_WING = "aes256gcm-xwingdraft11-signed-attached";
  static final String HQC = "aes256gcm-hqc192-20261012-signed-attached";
  static final List<String> NAMES = List.of(SLH_DSA, X_WING, HQC);

  private static final String SIG_ALG = SlhDsaScheme.Sha2Small128.ALG_ID;
  private static final List<String> KEY_SETTINGS = List.of("secret", "public-key", "private-key");
  private static final int FRAME_SIZE = 65_536;
  private static final int SIZE = 5000;
  private static final HexFormat HEX = HexFormat.of();

  private Vectors() {}

  static String resource(String name) {
    return "/vectors/" + name + ".vec";
  }

  /** Seals a new envelope for the named vector and returns the vector file's text. */
  static String generate(String name) {
    var fields = new LinkedHashMap<String, String>();
    fields.put("name", name);
    if (SLH_DSA.equals(name)) {
      fields.put(
          "description",
          "AES-256-GCM-SHA256, one LOCAL-HKDF-SHA256 slot, signed with SLH-DSA-SHA2-128s"
              + " (bulla-bouncycastle), attached; "
              + SIZE
              + " bytes in one frame. Not reproducible: SLH-DSA signing is hedged.");
    } else if (HQC.equals(name)) {
      fields.put(
          "description",
          "AES-256-GCM-SHA256, one HQC-192-20261012-SHA256 slot (bulla-bouncycastle; the key pair"
              + " of the first HQC-192 known-answer test of the HQC specification of 2026-10-12),"
              + " signed with SLH-DSA-SHA2-128s, attached; "
              + SIZE
              + " bytes in one frame. Not reproducible: HQC encapsulation is randomized and"
              + " SLH-DSA signing is hedged.");
    } else {
      fields.put(
          "description",
          "AES-256-GCM-SHA256, one X-WING-DRAFT-11-SHA256 slot (bulla-bouncycastle; the key pair"
              + " of draft-connolly-cfrg-xwing-kem-11's first test vector), signed with"
              + " SLH-DSA-SHA2-128s, attached; "
              + SIZE
              + " bytes in one frame. Not reproducible: X-Wing encapsulation is randomized and"
              + " SLH-DSA signing is hedged.");
    }
    fields.put("expect", "open");
    fields.put("reproduce", "false");
    fields.put("deployment", "test");
    fields.put("enc", Ciphers.AES_256_GCM);
    fields.put("frame-size", Integer.toString(FRAME_SIZE));
    if (SLH_DSA.equals(name)) {
      key(fields, "local", KeyAlgs.LOCAL_HKDF_SHA256, "local-kid");
      fields.put("key.1.secret", HEX.formatHex(secret()));
    } else if (HQC.equals(name)) {
      var kat = HqcKeyWrapperTest.HQC_192.first();
      key(fields, "hqc", HqcKeyWrapper.Hqc192.ALG_ID, "hqc-kid");
      fields.put("key.1.public-key", kat.get("pk"));
      fields.put("key.1.private-key", kat.get("sk"));
    } else {
      var draft = Records.read(XWingKeyWrapperTest.VECTORS).getFirst();
      key(fields, "xwing", XWingKeyWrapper.ALG_ID, "xwing-kid");
      fields.put("key.1.public-key", draft.get("pk"));
      fields.put("key.1.private-key", draft.get("seed"));
    }
    fields.put("signer.1.name", "writer");
    fields.put("signer.1.sid", "writer-sid");
    fields.put("signer.1.alg", SIG_ALG);
    fields.put("signer.1.public-key", HEX.formatHex(Schemes.publicKey(SIG_ALG)));
    fields.put("seal.keys", fields.get("key.1.name"));
    fields.put("seal.signer", "writer");
    Context ctx = Context.of("table", "patients", "id", "42");
    fields.put("context", HEX.formatHex(ctx.encoded()));
    byte[] plaintext = plaintext();
    fields.put("plaintext", HEX.formatHex(plaintext));
    var sealer =
        builder(fields, Optional.of(Schemes.privateKey(SIG_ALG))).sealSigner("writer").build();
    fields.put("envelope", HEX.formatHex(sealer.sealer(Kind.raw()).seal(ctx, plaintext).bytes()));
    var text = new StringBuilder();
    text.append("# Bulla format test vector (headerVersion 1, dataVersion 1).\n");
    text.append(
        "# File format: docs/format/vectors.md. Generated by bulla-bouncycastle; do not edit.\n");
    fields.forEach((key, value) -> text.append(key).append(" = ").append(value).append('\n'));
    return text.toString();
  }

  /**
   * A reader configured from a vector's fields: its key and its trusted signer, public key only.
   */
  static Bulla opener(Map<String, String> fields) {
    return builder(fields, Optional.empty()).openOnly().build();
  }

  private static void key(Map<String, String> fields, String name, String alg, String kid) {
    fields.put("key.1.name", name);
    fields.put("key.1.alg", alg);
    fields.put("key.1.kid", kid);
    fields.put("key.1.state", "active");
    fields.put("key.1.signatures", "required");
  }

  private static BullaBuilder builder(Map<String, String> fields, Optional<byte[]> privateKey) {
    var settings = new HashMap<String, String>();
    for (String setting : KEY_SETTINGS) {
      var hex = fields.get("key.1." + setting);
      if (hex != null) {
        settings.put(setting, Base64.getEncoder().encodeToString(HEX.parseHex(hex)));
      }
    }
    var key =
        new KeyConfig(
            fields.get("key.1.name"),
            fields.get("key.1.alg"),
            fields.get("key.1.kid"),
            KeyState.ACTIVE,
            Optional.of(SignaturePolicy.REQUIRED),
            List.of(),
            KeySettings.of(settings));
    var signer =
        Identity.of(
            fields.get("signer.1.name"),
            new IdentityKey(
                fields.get("signer.1.sid"),
                fields.get("signer.1.alg"),
                HEX.parseHex(fields.get("signer.1.public-key")),
                privateKey,
                Optional.empty()));
    var builder = Bulla.builder().deployment(fields.get("deployment")).key(key);
    return privateKey.isPresent() ? builder.signer(signer) : builder.verifier(signer);
  }

  private static byte[] secret() {
    byte[] bytes = new byte[32];
    for (int i = 0; i < bytes.length; i++) {
      bytes[i] = (byte) (i + 1);
    }
    return bytes;
  }

  private static byte[] plaintext() {
    byte[] bytes = new byte[SIZE];
    for (int i = 0; i < SIZE; i++) {
      bytes[i] = (byte) (i * 31 + 7);
    }
    return bytes;
  }
}
