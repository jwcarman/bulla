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

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.ResourceBundle;
import java.util.Set;
import java.util.UUID;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.ConfigurationSummary;
import org.jwcarman.bulla.config.ConfigurationSummary.Key;
import org.jwcarman.bulla.config.ConfigurationSummary.Signer;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.SignatureSchemes;
import org.jwcarman.bulla.internal.crypto.JcaHash;
import org.jwcarman.bulla.internal.engine.TrustedSigner;

/**
 * Writes the CycloneDX 1.6 cryptography bill of materials of one instance (see {@link Bulla#cbom}):
 * its algorithms, its keys and signers, and {@code bulla-core}, which provides the algorithms. It
 * is built from the build's own model, the {@link StartupSummary.Built} and the {@link
 * ConfigurationSummary} (whose roles and fingerprints it reuses), never from a secret. Properties
 * in the {@code bulla:} namespace carry what the schema has no field for: how each algorithm is
 * used, and each key's role and custody.
 *
 * <p>The dependency graph reads: the application depends on {@code bulla-core}; {@code bulla-core}
 * provides the algorithms it implements itself (an add-on's or a third party's have no provider
 * here); each key and signer depends on its algorithm.
 */
final class Cbom {

  private static final String SPEC_VERSION = "1.6";
  private static final String GROUP = "org.jwcarman.bulla";
  private static final String BULLA_CORE = "bulla-core";
  private static final String VERSION_FIELD = "version";
  private static final String VERSION =
      ResourceBundle.getBundle("org.jwcarman.bulla.version").getString(VERSION_FIELD);
  private static final String PURL = "pkg:maven/" + GROUP + "/" + BULLA_CORE + "@" + VERSION;

  private static final String APPLICATION = "application";
  private static final String LIBRARY = "library";
  private static final String ALGORITHM = "algorithm";
  private static final String ALGORITHM_REF = ALGORITHM + ":";
  private static final String KEY_REF = "key:";
  private static final String SIGNER_REF = "signer:";
  private static final String ASSET = "cryptographic-asset";
  private static final String RELATED = "related-crypto-material";
  private static final String NAME = "name";
  private static final String TYPE = "type";
  private static final String BOM_REF = "bom-ref";
  private static final String VALUE = "value";
  private static final String DEPENDS_ON = "dependsOn";

  private static final String USE = "bulla:use";
  private static final String ROLE = "bulla:role";
  private static final String CUSTODY = "bulla:custody";
  private static final String PRIVATE_KEY_REF = "private-key-ref";
  private static final String PRIVATE_KEY = "private-key";
  private static final String FORBIDDEN = "forbidden";
  private static final String UNKNOWN = "unknown";
  private static final String LOCAL = "local";
  private static final String FORMAT = "format";

  /** The format's slot wrap, named as itself rather than as a data cipher suite. */
  private static final String SLOT_WRAP = "AES-256-GCM";

  /**
   * The algorithms {@code bulla-core} itself implements: its built-in key wrappers, data ciphers
   * and signature schemes, and the format's own. The add-on ids in {@link KeyAlgs} are implemented
   * by their modules, so they are not here.
   */
  private static final Set<String> IMPLEMENTED_BY_CORE =
      Set.of(
          KeyAlgs.LOCAL_HKDF_SHA256,
          KeyAlgs.LOCAL_HKDF_SHA384,
          KeyAlgs.ML_KEM_768,
          KeyAlgs.ML_KEM_1024,
          KeyAlgs.ML_KEM_1024_SHA384,
          Ciphers.AES_256_GCM,
          Ciphers.AES_256_GCM_SHA384,
          Ciphers.CHACHA20_POLY1305,
          SignatureSchemes.ML_DSA_44,
          SignatureSchemes.ML_DSA_65,
          SignatureSchemes.ML_DSA_87,
          SLOT_WRAP,
          "HKDF-SHA256",
          "HKDF-SHA384",
          "HMAC-SHA256",
          "HMAC-SHA384");

  /** Custody by algorithm id: every id names its backend by its prefix. */
  private static final Map<String, String> CUSTODY_BY_PREFIX =
      Map.of(
          "LOCAL-", LOCAL,
          "ML-KEM-", LOCAL,
          "X-WING-", LOCAL,
          "HQC-", LOCAL,
          "AWS-KMS-", "aws-kms",
          "GCP-KMS-", "gcp-kms",
          "AZURE-KV-", "azure-key-vault",
          "OPENBAO-", "openbao",
          "PKCS11-", "pkcs11");

  private Cbom() {}

  /**
   * The whole document, as compact JSON.
   *
   * @param built the build's configuration
   * @param summary its redacted model, for each key's and signer's role and each public key's
   *     fingerprint
   * @param includeKeyRefs whether to list each key's {@code kid} and each {@code private-key-ref}
   * @param now when the inventory is taken; written to the second
   * @param serial the document's serial number
   */
  static String json(
      StartupSummary.Built built,
      ConfigurationSummary summary,
      boolean includeKeyRefs,
      Instant now,
      UUID serial) {
    var keys = listedKeys(built, summary);
    var signers = listedSigners(built, summary);
    var uses = uses(built, summary, keys, signers);

    var json = new JsonWriter().object();
    json.name("$schema").value("http://cyclonedx.org/schema/bom-" + SPEC_VERSION + ".schema.json");
    json.name("bomFormat").value("CycloneDX");
    json.name("specVersion").value(SPEC_VERSION);
    json.name("serialNumber").value("urn:uuid:" + serial);
    json.name(VERSION_FIELD).value(1);
    metadata(json, summary.header().deployment(), now);

    json.name("components").array();
    library(json, BULLA_CORE);
    uses.forEach((alg, use) -> algorithm(json, alg, use));
    keys.forEach(key -> key(json, built, key, includeKeyRefs));
    signers.forEach(signer -> signer(json, signer, includeKeyRefs));
    json.endArray();

    dependencies(json, uses.keySet(), keys, signers);
    return json.endObject().toString();
  }

  /**
   * Where a key is kept: from its {@code private-key-ref} when it has one, since the holder then
   * has the private key; else from its algorithm id's prefix. {@code unknown} when neither says.
   */
  static String custody(String alg, Optional<String> privateKeyRef) {
    return privateKeyRef.map(Cbom::heldBy).orElseGet(() -> byPrefix(alg));
  }

  /**
   * The holder of a reference, from its form, as each module's {@code PrivateKeyHolder} reads it.
   */
  private static String heldBy(String ref) {
    if (ref.startsWith("arn:aws") && ref.contains(":kms:")) {
      return "aws-kms";
    }
    if (ref.startsWith("projects/") && ref.contains("/cryptoKeyVersions/")) {
      return "gcp-kms";
    }
    if (ref.startsWith("openbao:")) {
      return "openbao";
    }
    return UNKNOWN;
  }

  private static String byPrefix(String alg) {
    return CUSTODY_BY_PREFIX.entrySet().stream()
        .filter(entry -> alg.startsWith(entry.getKey()))
        .map(Map.Entry::getValue)
        .findFirst()
        .orElse(UNKNOWN);
  }

  /** A configured key that is not forbidden, with its summary entry. */
  private record Listed(KeyConfig config, Key key) {}

  /** A name and value for what the schema has no field for. */
  private record Property(String name, String value) {}

  /** The CycloneDX type, optional id and NIST state of a related-crypto-material entry. */
  private record Material(String type, String id, String state) {}

  /** A trusted signer that is not forbidden, with its summary entry. */
  private record ListedSigner(TrustedSigner trusted, Signer signer) {}

  /** The summary lists keys and signers in configuration order, as the build holds them. */
  private static List<Listed> listedKeys(StartupSummary.Built built, ConfigurationSummary summary) {
    var keys = summary.keys();
    var listed = new ArrayList<Listed>();
    for (int i = 0; i < keys.size(); i++) {
      if (!keys.get(i).role().equals(FORBIDDEN)) {
        listed.add(new Listed(built.keys().get(i), keys.get(i)));
      }
    }
    return listed;
  }

  private static List<ListedSigner> listedSigners(
      StartupSummary.Built built, ConfigurationSummary summary) {
    var signers = summary.signers();
    var listed = new ArrayList<ListedSigner>();
    for (int i = 0; i < signers.size(); i++) {
      if (!signers.get(i).role().equals(FORBIDDEN)) {
        listed.add(new ListedSigner(built.signers().get(i), signers.get(i)));
      }
    }
    return listed;
  }

  /**
   * Each algorithm and how it is used: the seal cipher encrypts data, key algorithms wrap keys,
   * schemes sign, and the format itself uses the slot wrap's AES-256-GCM and the HKDF and HMAC of
   * each suite hash in use (the seal cipher's and each key algorithm's).
   */
  private static Map<String, Set<String>> uses(
      StartupSummary.Built built,
      ConfigurationSummary summary,
      List<Listed> keys,
      List<ListedSigner> signers) {
    Map<String, Set<String>> uses = new LinkedHashMap<>();
    var hashes = EnumSet.noneOf(JcaHash.class);
    var policy = built.policy();
    if (!policy.openOnly()) {
      use(uses, summary.header().cipher(), "data");
      hashes.add(JcaHash.of(policy.sealCipher().hash()));
    }
    for (Listed key : keys) {
      use(uses, key.key().alg(), "key-wrapping");
      hashes.add(built.algorithms().wrapperHash(key.key().alg()));
    }
    signers.forEach(signer -> use(uses, signer.signer().alg(), "signature"));
    use(uses, SLOT_WRAP, FORMAT);
    for (JcaHash hash : hashes) {
      var suffix = hash.name().replace("_", "");
      use(uses, "HKDF-" + suffix, FORMAT);
      use(uses, "HMAC-" + suffix, FORMAT);
    }
    return uses;
  }

  private static void use(Map<String, Set<String>> uses, String alg, String use) {
    uses.computeIfAbsent(alg, _ -> new LinkedHashSet<>()).add(use);
  }

  private static void metadata(JsonWriter json, String deployment, Instant now) {
    json.name("metadata").object();
    json.name("timestamp").value(now.truncatedTo(ChronoUnit.SECONDS).toString());
    json.name("tools").object().name("components").array();
    library(json, null);
    json.endArray().endObject();
    json.name("component").object();
    json.name(TYPE).value(APPLICATION);
    json.name(BOM_REF).value(APPLICATION);
    json.name(NAME).value(deployment.isEmpty() ? APPLICATION : deployment);
    json.endObject();
    json.endObject();
  }

  /** {@code bulla-core}; as a tool it has no bom-ref, which must be unique in the document. */
  private static void library(JsonWriter json, String bomRef) {
    json.object();
    json.name(TYPE).value(LIBRARY);
    optional(json, BOM_REF, bomRef);
    json.name("group").value(GROUP);
    json.name(NAME).value(BULLA_CORE);
    json.name(VERSION_FIELD).value(VERSION);
    json.name("purl").value(PURL);
    json.endObject();
  }

  private static void algorithm(JsonWriter json, String alg, Set<String> uses) {
    json.object();
    json.name(TYPE).value(ASSET);
    json.name(BOM_REF).value(ALGORITHM_REF + alg);
    json.name(NAME).value(alg);
    json.name("cryptoProperties").object();
    json.name("assetType").value(ALGORITHM);
    json.name("algorithmProperties").object();
    var facts = CbomFacts.of(alg);
    if (facts.isPresent()) {
      facts(json, facts.get());
    } else {
      json.name("primitive").value(UNKNOWN);
    }
    json.endObject();
    facts.map(CbomFacts::oid).ifPresent(oid -> json.name("oid").value(oid));
    json.endObject();
    properties(json, uses.stream().map(use -> new Property(USE, use)).toList());
    json.endObject();
  }

  private static void facts(JsonWriter json, CbomFacts facts) {
    json.name("primitive").value(facts.primitive());
    optional(json, "parameterSetIdentifier", facts.parameterSet());
    optional(json, "mode", facts.mode());
    json.name("cryptoFunctions").array();
    facts.functions().forEach(json::value);
    json.endArray();
    if (facts.classicalLevel() != null) {
      json.name("classicalSecurityLevel").value(facts.classicalLevel());
    }
    if (facts.quantumLevel() != null) {
      json.name("nistQuantumSecurityLevel").value(facts.quantumLevel());
    }
  }

  private static void key(
      JsonWriter json, StartupSummary.Built built, Listed listed, boolean includeKeyRefs) {
    var config = listed.config();
    var key = listed.key();
    var ref = config.settings().optional(PRIVATE_KEY_REF);
    var properties = new ArrayList<Property>();
    properties.add(new Property(ROLE, key.role()));
    properties.add(new Property(CUSTODY, custody(key.alg(), ref)));
    if (includeKeyRefs) {
      ref.ifPresent(value -> properties.add(new Property("bulla:" + PRIVATE_KEY_REF, value)));
    }
    related(
        json,
        KEY_REF + key.name(),
        key.name(),
        new Material(
            keyType(built, config), includeKeyRefs ? config.kid() : null, state(key.role())),
        key.alg(),
        properties);
  }

  /**
   * A public-key wrapper's key is a key pair: {@code private-key} where this instance can open with
   * it, {@code public-key} for a writer-only key. Any other wrapper's key is a secret key.
   */
  private static String keyType(StartupSummary.Built built, KeyConfig config) {
    if (!built.algorithms().wrapper(config.alg()).orElseThrow().sealsWithPublicKey()) {
      return "secret-key";
    }
    var settings = config.settings();
    return settings.optional(PRIVATE_KEY).isPresent()
            || settings.optional(PRIVATE_KEY_REF).isPresent()
        ? PRIVATE_KEY
        : "public-key";
  }

  private static void signer(JsonWriter json, ListedSigner listed, boolean includeKeyRefs) {
    var signer = listed.signer();
    var ref = listed.trusted().key().privateKeyRef();
    var properties = new ArrayList<Property>();
    properties.add(new Property("bulla:identity", signer.identity()));
    properties.add(new Property(ROLE, signer.role()));
    properties.add(new Property(CUSTODY, ref.map(Cbom::heldBy).orElse(LOCAL)));
    properties.add(new Property("bulla:public-key", signer.publicKey()));
    if (includeKeyRefs) {
      ref.ifPresent(value -> properties.add(new Property("bulla:" + PRIVATE_KEY_REF, value)));
    }
    related(
        json,
        SIGNER_REF + signer.sid(),
        signer.identity(),
        new Material(
            listed.trusted().signingKey() ? PRIVATE_KEY : "public-key",
            signer.sid(),
            state(signer.role())),
        signer.alg(),
        properties);
  }

  private static void related(
      JsonWriter json,
      String bomRef,
      String name,
      Material material,
      String alg,
      List<Property> properties) {
    json.object();
    json.name(TYPE).value(ASSET);
    json.name(BOM_REF).value(bomRef);
    json.name(NAME).value(name);
    json.name("cryptoProperties").object();
    json.name("assetType").value(RELATED);
    json.name("relatedCryptoMaterialProperties").object();
    json.name(TYPE).value(material.type());
    optional(json, "id", material.id());
    json.name("state").value(material.state());
    json.name("algorithmRef").value(ALGORITHM_REF + alg);
    json.endObject();
    json.endObject();
    properties(json, properties);
    json.endObject();
  }

  /**
   * NIST SP 800-57 key states, as CycloneDX names them: a decrypt-only key may still process (open)
   * but not apply protection, which is {@code deactivated}; every other listed key is {@code
   * active}.
   */
  private static String state(String role) {
    return role.equals("decrypt-only") ? "deactivated" : "active";
  }

  private static void properties(JsonWriter json, List<Property> properties) {
    json.name("properties").array();
    for (Property property : properties) {
      json.object().name(NAME).value(property.name()).name(VALUE).value(property.value());
      json.endObject();
    }
    json.endArray();
  }

  private static void optional(JsonWriter json, String name, String value) {
    if (value != null) {
      json.name(name).value(value);
    }
  }

  private static void dependencies(
      JsonWriter json, Set<String> algs, List<Listed> keys, List<ListedSigner> signers) {
    json.name("dependencies").array();
    json.object().name("ref").value(APPLICATION).name(DEPENDS_ON).array();
    json.value(BULLA_CORE).endArray().endObject();
    json.object().name("ref").value(BULLA_CORE).name("provides").array();
    algs.stream()
        .filter(IMPLEMENTED_BY_CORE::contains)
        .forEach(alg -> json.value(ALGORITHM_REF + alg));
    json.endArray().endObject();
    keys.forEach(key -> dependency(json, KEY_REF + key.key().name(), key.key().alg()));
    signers.forEach(
        signer -> dependency(json, SIGNER_REF + signer.signer().sid(), signer.signer().alg()));
    algs.forEach(alg -> json.object().name("ref").value(ALGORITHM_REF + alg).endObject());
    json.endArray();
  }

  private static void dependency(JsonWriter json, String ref, String alg) {
    json.object().name("ref").value(ref).name(DEPENDS_ON).array();
    json.value(ALGORITHM_REF + alg).endArray().endObject();
  }
}
