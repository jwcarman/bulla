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

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.NamedParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.internal.crypto.EntropyRandom;
import org.jwcarman.bulla.internal.crypto.Sha256;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.header.TextForm;

/**
 * Every published format test vector, built deterministically: fixed keys, and every random input
 * of sealing derived from the vector's name. {@link #openVectors()} must open; {@link
 * #failVectors()} has one vector per tamper class of spec section 14 (built by {@link Tampers}) and
 * must fail with the generic exception.
 */
final class VectorCatalog {

  static final String DEPLOYMENT = "test";
  static final String AES = Ciphers.AES_256_GCM;
  static final String CHACHA = Ciphers.CHACHA20_POLY1305;
  static final int FRAME_SIZE = 4096;
  static final int DEFAULT_SIZE = 5000;
  static final Context CTX = Context.of("table", "patients", "id", "42");
  static final Context OTHER_CTX = Context.of("table", "patients", "id", "43");
  static final String SIGNER_NAME = "writer";
  static final String SIGNER_SID = "writer-sid";
  static final String OTHER_SIGNER_NAME = "other";
  static final String OTHER_SIGNER_SID = "other-sid";

  static final String LOCAL_KEY = "local";
  static final String SPARE_KEY = "spare";
  static final String LOCAL_SHA384_KEY = "local-sha384";
  static final String KEM_768_KEY = "kem768";
  static final String KEM_1024_KEY = "kem1024";
  static final String KEM_1024_SHA384_KEY = "kem1024-sha384";

  private static final int SEED_PREFIX = 22;
  private static final int RANDOM_LENGTH = 32;
  private static final int NONCE_PREFIX_LENGTH = 7;
  private static final String LABEL = "bulla-test-vectors/";

  // The JCA parameter-set names, which also seed the pairs.
  private static final KeyPair KEM_768 = pair("ML-KEM-768");
  private static final KeyPair KEM_1024 = pair("ML-KEM-1024");
  private static final Map<String, KeyPair> DSA =
      List.of("ML-DSA-44", "ML-DSA-65", "ML-DSA-87").stream()
          .collect(Collectors.toMap(Function.identity(), VectorCatalog::pair));

  private VectorCatalog() {}

  /** Every vector: the open vectors, the limit vectors, then the fail vectors. */
  static List<VectorFile> all() {
    var all = new ArrayList<>(openVectors());
    all.addAll(limitVectors());
    all.addAll(failVectors());
    return all;
  }

  /** The vectors that open, every one reproducible. */
  static List<VectorFile> openVectors() {
    var vectors = new ArrayList<VectorFile>();
    for (String enc : List.of(AES, CHACHA)) {
      for (String key : List.of(LOCAL_KEY, KEM_768_KEY, KEM_1024_KEY)) {
        for (boolean signed : List.of(false, true)) {
          for (boolean detached : List.of(false, true)) {
            vectors.add(matrix(enc, key, signed, detached).seal());
          }
        }
      }
    }
    vectors.add(
        new Spec("empty-plaintext", "Empty plaintext: exactly one empty final frame; signed.")
            .signer("ML-DSA-44")
            .size(0)
            .seal());
    vectors.add(
        new Spec(
                "exact-multiple-of-frame-size",
                "8192 bytes in 4096-byte frames: two full frames, the second final.")
            .size(2 * FRAME_SIZE)
            .seal());
    vectors.add(
        new Spec("context-none", "Context.none(): ctxBytes 01 00 00.")
            .size(32)
            .context(Context.none())
            .seal());
    vectors.add(
        new Spec(
                "context-utf8-sort",
                "Keys where UTF-16 and UTF-8 order differ (U+FF61 sorts before U+1F600 by"
                    + " UTF-8 bytes), and a key that is a prefix of another.")
            .size(32)
            .context(
                Context.of(
                    "\uD83D\uDE00",
                    "grinning face",
                    "\uFF61",
                    "halfwidth full stop",
                    "ab",
                    "2",
                    "a",
                    "1"))
            .seal());
    vectors.add(
        new Spec(
                "two-slot-local-mlkem768",
                "Two slots wrapping one DEK: LOCAL-HKDF-SHA256 then ML-KEM-768-SHA256; signed.")
            .keys(LOCAL_KEY, KEM_768_KEY)
            .signer("ML-DSA-87")
            .seal());
    vectors.add(
        new Spec(
                "text-form-attached",
                "An attached envelope in its text form (bulla1. + base64url).")
            .size(32)
            .form(Form.TEXT)
            .seal());
    vectors.add(
        new Spec(
                "text-form-detached",
                "A detached header and body, each in its own text form; signed.")
            .size(32)
            .signer("ML-DSA-65")
            .form(Form.DETACHED_TEXT)
            .seal());
    vectors.add(
        new Spec(
                "two-slot-writer-only-mlkem768-local",
                "Two slots: ML-KEM-768-SHA256 first, whose key is writer-only here (no private key), then"
                    + " LOCAL-HKDF-SHA256. The ML-KEM slot cannot be recovered, so the open falls"
                    + " through to the LOCAL slot; signed.")
            .keys(KEM_768_KEY, LOCAL_KEY)
            .writerOnly(KEM_768_KEY)
            .signer("ML-DSA-65")
            .seal());
    vectors.add(
        new Spec(
                "aes256gcmsha384-mlkem1024sha384-signed-attached",
                "The CNSA 2.0 profile, all SHA-384: AES-256-GCM-SHA384, one ML-KEM-1024-SHA384"
                    + " slot, signed by ML-DSA-87.")
            .enc(Ciphers.AES_256_GCM_SHA384)
            .keys(KEM_1024_SHA384_KEY)
            .signer("ML-DSA-87")
            .seal());
    vectors.add(
        new Spec(
                "aes256gcm-mlkem1024sha384-unsigned-attached",
                "A SHA-384 slot under a SHA-256 data suite: AES-256-GCM-SHA256, one"
                    + " ML-KEM-1024-SHA384 slot; unsigned.")
            .keys(KEM_1024_SHA384_KEY)
            .seal());
    vectors.add(
        new Spec(
                "aes256gcmsha384-localsha384-unsigned-attached",
                "All SHA-384 with a local key: AES-256-GCM-SHA384, one LOCAL-HKDF-SHA384 slot;"
                    + " unsigned.")
            .enc(Ciphers.AES_256_GCM_SHA384)
            .keys(LOCAL_SHA384_KEY)
            .seal());
    return vectors;
  }

  /** Open vectors at a format limit, forged rather than sealed (built by {@link Tampers}). */
  static List<VectorFile> limitVectors() {
    return new Tampers(openVectors()).limits();
  }

  /** One fail vector per tamper class. */
  static List<VectorFile> failVectors() {
    return new Tampers(openVectors()).all();
  }

  private static Spec matrix(String enc, String key, boolean signed, boolean detached) {
    String encSlug = enc.equals(AES) ? "aes256gcm" : "chacha20poly1305";
    String keySlug = key.equals(LOCAL_KEY) ? "local" : "mlkem" + key.substring(3);
    String name =
        String.join(
            "-",
            encSlug,
            keySlug,
            signed ? "signed" : "unsigned",
            detached ? "detached" : "attached");
    String description =
        enc
            + ", one "
            + algOf(key)
            + " slot, "
            + (signed ? "signed by ML-DSA-65" : "unsigned")
            + ", "
            + (detached ? "detached" : "attached")
            + "; 5000 bytes in 4096-byte frames.";
    var spec =
        new Spec(name, description)
            .enc(enc)
            .keys(key)
            .form(detached ? Form.DETACHED : Form.ATTACHED);
    return signed ? spec.signer("ML-DSA-65") : spec;
  }

  static String algOf(String key) {
    return switch (key) {
      case KEM_768_KEY -> Vectors.KEM_768;
      case KEM_1024_KEY -> Vectors.KEM_1024;
      case KEM_1024_SHA384_KEY -> Vectors.KEM_1024_SHA384;
      case LOCAL_SHA384_KEY -> Vectors.LOCAL_SHA384;
      default -> Vectors.LOCAL;
    };
  }

  /** Writes key {@code n}'s configuration: one of the fixed keys. */
  static void putKey(VectorFile v, int n, String key, String signatures) {
    putKey(v, n, key, signatures, false);
  }

  /**
   * Writes key {@code n}'s configuration: one of the fixed keys, without its ML-KEM private key
   * when {@code writerOnly}.
   */
  static void putKey(VectorFile v, int n, String key, String signatures, boolean writerOnly) {
    String prefix = "key." + n + ".";
    String alg = algOf(key);
    v.put(prefix + "name", key)
        .put(prefix + "alg", alg)
        .put(prefix + "kid", key + "-kid")
        .put(prefix + "state", "active")
        .put(prefix + "signatures", signatures);
    if (Vectors.isLocal(alg)) {
      v.putHex(prefix + "secret", derive(key + "/secret", RANDOM_LENGTH));
    } else {
      KeyPair pair = key.equals(KEM_768_KEY) ? KEM_768 : KEM_1024;
      v.putHex(prefix + "public-key", tail(pair.getPublic().getEncoded()));
      if (!writerOnly) {
        v.putHex(prefix + "private-key", tail(pair.getPrivate().getEncoded()));
      }
    }
  }

  /** Writes signer {@code n}: the writer, with a fixed key pair of {@code alg}. */
  static void putSigner(VectorFile v, int n, String alg) {
    putSigner(v, n, alg, SIGNER_NAME, SIGNER_SID);
  }

  /** Writes signer {@code n} with a name and sid, and the fixed key pair of {@code alg}. */
  static void putSigner(VectorFile v, int n, String alg, String name, String sid) {
    String prefix = "signer." + n + ".";
    KeyPair pair = DSA.get(alg);
    v.put(prefix + "name", name)
        .put(prefix + "sid", sid)
        .put(prefix + "alg", alg)
        .putHex(prefix + "public-key", tail(pair.getPublic().getEncoded()))
        .putHex(prefix + "private-key", tail(pair.getPrivate().getEncoded()));
  }

  /** The raw key after the JDK's fixed 22-byte X.509 or seed-only PKCS#8 prefix. */
  private static byte[] tail(byte[] encoded) {
    return Arrays.copyOfRange(encoded, SEED_PREFIX, encoded.length);
  }

  /** {@code length} bytes from SHA-256 in counter mode over a label: fixed, distinct values. */
  static byte[] derive(String label, int length) {
    var out = new ByteWriter();
    for (int block = 0; block * RANDOM_LENGTH < length; block++) {
      out.raw(Sha256.digest((LABEL + label + "/" + block).getBytes(StandardCharsets.US_ASCII)));
    }
    return Arrays.copyOf(out.toByteArray(), length);
  }

  /** A key pair generated from a seed derived from {@code alg}. */
  private static KeyPair pair(String alg) {
    try {
      var generator = KeyPairGenerator.getInstance(alg);
      generator.initialize(
          new NamedParameterSpec(alg),
          new EntropyRandom(
              out -> System.arraycopy(derive(alg + "/seed", out.length), 0, out, 0, out.length)));
      return generator.generateKeyPair();
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  /** How a vector stores its envelope. */
  enum Form {
    /** {@code envelope}: an attached envelope. */
    ATTACHED,
    /** {@code header} and {@code body}: a detached pair. */
    DETACHED,
    /** {@code text}: the text form of an attached envelope. */
    TEXT,
    /** {@code header-text} and {@code body-text}: the text forms of a detached pair. */
    DETACHED_TEXT
  }

  /** What one reproducible vector seals; every random input is derived from its name. */
  static final class Spec {

    private final String name;
    private final String description;
    private String deployment = DEPLOYMENT;
    private String enc = AES;
    private List<String> keys = List.of(LOCAL_KEY);
    private Optional<String> signer = Optional.empty();
    private List<String> writerOnly = List.of();
    private Form form = Form.ATTACHED;
    private int size = DEFAULT_SIZE;
    private Context ctx = CTX;

    Spec(String name, String description) {
      this.name = name;
      this.description = description;
    }

    Spec deployment(String value) {
      deployment = value;
      return this;
    }

    Spec enc(String value) {
      enc = value;
      return this;
    }

    Spec keys(String... value) {
      keys = List.of(value);
      return this;
    }

    Spec signer(String alg) {
      signer = Optional.of(alg);
      return this;
    }

    Spec form(Form value) {
      form = value;
      return this;
    }

    Spec writerOnly(String... value) {
      writerOnly = List.of(value);
      return this;
    }

    Spec size(int value) {
      size = value;
      return this;
    }

    Spec context(Context value) {
      ctx = value;
      return this;
    }

    VectorFile seal() {
      var v =
          new VectorFile()
              .put("name", name)
              .put("description", description)
              .put("expect", "open")
              .put("reproduce", "true")
              .put("deployment", deployment)
              .put("enc", enc)
              .put("frame-size", Integer.toString(FRAME_SIZE));
      String signatures = signer.isPresent() ? "required" : "optional";
      for (int n = 1; n <= keys.size(); n++) {
        String key = keys.get(n - 1);
        putKey(v, n, key, signatures, writerOnly.contains(key));
      }
      signer.ifPresent(alg -> putSigner(v, 1, alg));
      v.put("seal.keys", String.join(", ", keys));
      signer.ifPresent(_ -> v.put("seal.signer", SIGNER_NAME));
      v.putHex("context", ctx.encoded())
          .putHex("plaintext", EngineFixtures.plaintext(size))
          .putHex("dek", derive(name + "/dek", RANDOM_LENGTH))
          .putHex("nonce-prefix", derive(name + "/nonce-prefix", NONCE_PREFIX_LENGTH));
      signer.ifPresent(_ ->
          v.putHex("sig-salt", derive(name + "/sig-salt", RANDOM_LENGTH))
              .putHex("sig-rnd", new byte[RANDOM_LENGTH]));
      for (int slot = 1; slot <= keys.size(); slot++) {
        boolean local = Vectors.isLocal(algOf(keys.get(slot - 1)));
        String field = (local ? "salt." : "kem-m.") + slot;
        v.putHex(field, derive(name + "/" + field, RANDOM_LENGTH));
      }
      switch (form) {
        case ATTACHED -> v.putHex("envelope", Vectors.resealAttached(v));
        case TEXT -> v.put("text", TextForm.encode(Vectors.resealAttached(v)));
        case DETACHED -> {
          Ops.Stored sealed = Vectors.resealStored(v);
          v.putHex("header", sealed.header().bytes()).putHex("body", sealed.body());
        }
        case DETACHED_TEXT -> {
          Ops.Stored sealed = Vectors.resealStored(v);
          v.put("header-text", TextForm.encode(sealed.header().bytes()))
              .put("body-text", TextForm.encode(sealed.body()));
        }
      }
      return v;
    }
  }
}
