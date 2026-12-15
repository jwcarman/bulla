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
package org.jwcarman.bulla;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.internal.engine.Engine;
import org.jwcarman.bulla.internal.engine.SeededEngines;
import org.jwcarman.bulla.internal.engine.SignAs;
import org.jwcarman.bulla.internal.header.TextForm;
import org.jwcarman.bulla.spi.KeySettings;

/**
 * Interprets a {@link VectorFile}: builds the configuration it describes, opens its envelope, and
 * re-seals a reproducible vector from its recorded random values.
 */
final class Vectors {

  static final String LOCAL = "LOCAL-HKDF-SHA256";
  static final String LOCAL_SHA384 = "LOCAL-HKDF-SHA384";
  static final String KEM_768 = "ML-KEM-768-SHA256";
  static final String KEM_1024 = "ML-KEM-1024-SHA256";
  static final String KEM_1024_SHA384 = "ML-KEM-1024-SHA384";

  /** The JDK's seed-only PKCS#8 prefix for an ML-KEM private key; the 64-byte seed follows. */
  private static final Map<String, String> KEM_PKCS8_PREFIX =
      Map.of(
          KEM_768, "3054020100300b060960864801650304040204428040",
          KEM_1024, "3054020100300b060960864801650304040304428040",
          KEM_1024_SHA384, "3054020100300b060960864801650304040304428040");

  private static final HexFormat HEX = HexFormat.of();
  private static final List<String> BUILT_IN_CIPHERS =
      List.of(Ciphers.AES_256_GCM, Ciphers.AES_256_GCM_SHA384, Ciphers.CHACHA20_POLY1305);
  private static final int CTX_VERSION = 1;

  private Vectors() {}

  /** The configuration the vector describes, as a reader would build it. */
  static Bulla opener(VectorFile v) {
    var builder = Bulla.builder().deployment(v.get("deployment")).sealCipher(v.get("enc"));
    keys(v).forEach(builder::key);
    // A vector's forbidden signer (forbid.sids) is one this reader does not configure.
    var forbiddenSids = v.list("forbid.sids");
    signers(v).stream()
        .filter(signer -> !forbiddenSids.contains(signer.keys().getFirst().sid()))
        .forEach(signer -> {
          if (signer.keys().getFirst().hasPrivateMaterial()) {
            builder.signer(signer);
          } else {
            builder.verifier(signer);
          }
        });
    builder.sealKeys(v.list("seal.keys").toArray(String[]::new));
    v.optional("seal.signer").ifPresent(builder::sealSigner);
    v.list("forbid.kids").forEach(builder::forbidKid);
    v.list("forbid.algs").forEach(builder::forbidAlg);
    // A vector's forbidden ciphers (forbid.ciphers) are ones this reader leaves out of
    // allow.ciphers.
    var forbiddenCiphers = v.list("forbid.ciphers");
    if (!forbiddenCiphers.isEmpty()) {
      BUILT_IN_CIPHERS.stream()
          .filter(cipher -> !forbiddenCiphers.contains(cipher))
          .forEach(builder::allowCipher);
    }
    return builder.build();
  }

  /** Opens the vector's envelope, whichever form it is in. */
  static Opened<byte[]> open(VectorFile v) {
    Bulla bulla = opener(v);
    Context ctx = context(v);
    if (v.has("text")) {
      return Ops.open(bulla, Envelope.fromText(v.get("text")), ctx);
    }
    if (v.has("header-text")) {
      return Ops.openBody(
          bulla, Header.fromText(v.get("header-text")), TextForm.decode(v.get("body-text")), ctx);
    }
    if (v.has("header")) {
      return Ops.openBody(bulla, Header.fromBytes(v.hex("header")), v.hex("body"), ctx);
    }
    return Ops.open(bulla, Envelope.fromBytes(v.hex("envelope")), ctx);
  }

  /** Re-seals a reproducible vector as an attached envelope. */
  static byte[] resealAttached(VectorFile v) {
    Reseal reseal = new Reseal(v);
    return reseal.check(reseal.engine.seal(v.hex("plaintext"), context(v), reseal.signAs));
  }

  /** Re-seals a reproducible vector as a header and a body stored apart. */
  static Ops.Stored resealStored(VectorFile v) {
    Reseal reseal = new Reseal(v);
    byte[] plaintext = v.hex("plaintext");
    var body = new ByteArrayOutputStream();
    byte[] header;
    try {
      header = reseal.engine.sealBody(context(v), body, reseal.signAs, out -> out.write(plaintext));
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    return reseal.check(new Ops.Stored(Header.fromBytes(header), body.toByteArray()));
  }

  /**
   * Decodes {@code ctxBytes} (spec section 6.3) and rebuilds the context through the public API.
   *
   * @throws IllegalArgumentException if the bytes are malformed or not what the API encodes
   */
  static Context context(VectorFile v) {
    byte[] bytes = v.hex("context");
    ByteBuffer in = ByteBuffer.wrap(bytes);
    if (in.get() != CTX_VERSION) {
      throw new IllegalArgumentException("unknown ctxVersion");
    }
    int count = Short.toUnsignedInt(in.getShort());
    var entries = new LinkedHashMap<String, String>();
    for (int i = 0; i < count; i++) {
      entries.put(str16(in), str16(in));
    }
    Context ctx = entries.isEmpty() ? Context.none() : Context.of(entries);
    if (in.hasRemaining() || !Arrays.equals(ctx.encoded(), bytes)) {
      throw new IllegalArgumentException("context is not canonical");
    }
    return ctx;
  }

  private static String str16(ByteBuffer in) {
    byte[] utf8 = new byte[Short.toUnsignedInt(in.getShort())];
    in.get(utf8);
    try {
      CharBuffer chars =
          StandardCharsets.UTF_8
              .newDecoder()
              .onMalformedInput(CodingErrorAction.REPORT)
              .onUnmappableCharacter(CodingErrorAction.REPORT)
              .decode(ByteBuffer.wrap(utf8));
      return chars.toString();
    } catch (CharacterCodingException e) {
      throw new IllegalArgumentException("context is not UTF-8", e);
    }
  }

  static List<KeyConfig> keys(VectorFile v) {
    var keys = new ArrayList<KeyConfig>();
    for (int n = 1; n <= v.count("key"); n++) {
      keys.add(key(v, "key." + n + "."));
    }
    return keys;
  }

  private static KeyConfig key(VectorFile v, String prefix) {
    String alg = v.get(prefix + "alg");
    var settings = new LinkedHashMap<String, String>();
    if (isLocal(alg)) {
      settings.put("secret", base64(v.hex(prefix + "secret")));
    } else {
      settings.put("public-key", base64(v.hex(prefix + "public-key")));
      if (v.has(prefix + "private-key")) {
        settings.put("private-key", base64(kemPkcs8(alg, v.hex(prefix + "private-key"))));
      }
    }
    return new KeyConfig(
        v.get(prefix + "name"),
        alg,
        v.get(prefix + "kid"),
        KeyState.valueOf(enumName(v.get(prefix + "state"))),
        Optional.of(SignaturePolicy.valueOf(enumName(v.get(prefix + "signatures")))),
        List.of(),
        KeySettings.of(settings));
  }

  /** Each vector signer, as an identity with that one key. */
  static List<Identity> signers(VectorFile v) {
    var signers = new ArrayList<Identity>();
    for (int n = 1; n <= v.count("signer"); n++) {
      String prefix = "signer." + n + ".";
      signers.add(
          Identity.of(
              v.get(prefix + "name"),
              new IdentityKey(
                  v.get(prefix + "sid"),
                  v.get(prefix + "alg"),
                  v.hex(prefix + "public-key"),
                  v.optional(prefix + "private-key").map(HEX::parseHex),
                  Optional.empty())));
    }
    return signers;
  }

  private static byte[] kemPkcs8(String alg, byte[] seed) {
    byte[] prefix = HEX.parseHex(KEM_PKCS8_PREFIX.get(alg));
    byte[] pkcs8 = Arrays.copyOf(prefix, prefix.length + seed.length);
    System.arraycopy(seed, 0, pkcs8, prefix.length, seed.length);
    return pkcs8;
  }

  /** Whether a key algorithm is a LOCAL suite, whose key is a secret and whose slot has a salt. */
  static boolean isLocal(String alg) {
    return alg.equals(LOCAL) || alg.equals(LOCAL_SHA384);
  }

  private static String base64(byte[] bytes) {
    return Base64.getEncoder().encodeToString(bytes);
  }

  private static String enumName(String value) {
    return value.toUpperCase(Locale.ROOT).replace('-', '_');
  }

  /** A seeded engine scripted with exactly the vector's random values. */
  private static final class Reseal {

    private final ScriptedEntropy engineEntropy;
    private final ScriptedEntropy wrapperEntropy;
    private final ScriptedEntropy signingEntropy;
    private final Engine engine;
    private final SignAs signAs;

    Reseal(VectorFile v) {
      if (!v.reproducible()) {
        throw new IllegalArgumentException(v.name() + " is not reproducible");
      }
      var all = keys(v);
      List<KeyConfig> sealKeys =
          v.list("seal.keys").stream()
              .map(
                  name -> all.stream().filter(k -> k.name().equals(name)).findFirst().orElseThrow())
              .toList();
      Optional<Identity> signer =
          v.optional("seal.signer")
              .map(name ->
                  signers(v).stream().filter(s -> s.name().equals(name)).findFirst().orElseThrow());
      var engineValues = new ArrayList<>(List.of(v.hex("dek"), v.hex("nonce-prefix")));
      var signingValues = new ArrayList<byte[]>();
      if (signer.isPresent()) {
        engineValues.add(v.hex("sig-salt"));
        signingValues.add(v.hex("sig-rnd"));
      }
      var wrapperValues = new ArrayList<byte[]>();
      for (int slot = 1; slot <= sealKeys.size(); slot++) {
        String field = isLocal(sealKeys.get(slot - 1).alg()) ? "salt." : "kem-m.";
        wrapperValues.add(v.hex(field + slot));
      }
      signAs = signer.<SignAs>map(s -> new SignAs.Identity(s.name())).orElse(new SignAs.None());
      engineEntropy = new ScriptedEntropy(engineValues);
      wrapperEntropy = new ScriptedEntropy(wrapperValues);
      signingEntropy = new ScriptedEntropy(signingValues);
      engine =
          SeededEngines.engine(
              new SeededEngines.Sealing(
                  v.get("deployment"),
                  v.get("enc"),
                  Integer.parseInt(v.get("frame-size")),
                  sealKeys,
                  signer),
              new SeededEngines.Seeds(engineEntropy, wrapperEntropy, signingEntropy));
    }

    <T> T check(T sealed) {
      engineEntropy.requireExhausted();
      wrapperEntropy.requireExhausted();
      signingEntropy.requireExhausted();
      return sealed;
    }
  }
}
