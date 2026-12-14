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
package org.jwcarman.bulla.autoconfigure;

import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.regex.Pattern;
import org.jwcarman.bulla.BullaBuilder;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.KeyState;
import org.jwcarman.bulla.SignaturePolicy;
import org.jwcarman.bulla.SignerConfig;
import org.jwcarman.bulla.spi.KeySettings;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * The {@code bulla.*} properties: the whole of a {@code Bulla} configuration. Each setting maps
 * onto one {@link BullaBuilder} call, and the builder validates all of it at startup. A property
 * under {@code bulla.*} that none of these records names fails startup, so a misspelled setting is
 * never silently ignored ({@code extra} maps accept any name). Spring Boot does not check
 * properties set through environment variables or {@code -D} system properties, so keep policy
 * settings ({@code signatures}, {@code state}, {@code forbid}, {@code allow}, {@code seal}) in
 * {@code application.yml} and use environment variables only to fill {@code ${...}} placeholders
 * for secrets. {@code toString} never shows a key, secret or token.
 *
 * @param deployment The deployment name (such as prod) bound into every writer signature, so a
 *     signed envelope cannot move between deployments. Required when signers are configured.
 * @param openOnly Whether this service only opens envelopes and never seals one, such as a reader
 *     holding an ML-KEM private key and only its writers' public keys. No seal setting may then be
 *     set, no key needs to be active, signers need only public keys and every key must be able to
 *     open. Defaults to false.
 * @param seal What new envelopes use: the data cipher, the sealing keys and the signer.
 * @param keys The complete allowlist of keys, by entry name. A slot naming any other key is never
 *     used. Entry names can be renamed freely; kid values never change.
 * @param signers Trusted writers, by entry name.
 * @param allow Add-on algorithms to enable.
 * @param forbid Ids that are refused whatever else is configured. Forbidding strands data.
 * @param openbao The OpenBao server, with bulla-openbao.
 * @param cbom The crypto inventory the {@code bulla} actuator endpoint serves.
 */
@ConfigurationProperties(prefix = "bulla", ignoreUnknownFields = false)
public record BullaProperties(
    String deployment,
    boolean openOnly,
    @DefaultValue Seal seal,
    @DefaultValue Map<String, Key> keys,
    @DefaultValue Map<String, Signer> signers,
    @DefaultValue Allow allow,
    @DefaultValue Forbid forbid,
    @DefaultValue OpenBao openbao,
    @DefaultValue Cbom cbom) {

  private static final String PUBLIC_KEY = "public-key";
  private static final String PRIVATE_KEY = "private-key";
  private static final String PRIVATE_KEY_REF = "private-key-ref";

  /** Keeps the configured order of keys and signers, read-only. */
  public BullaProperties {
    keys = Collections.unmodifiableMap(new LinkedHashMap<>(keys));
    signers = Collections.unmodifiableMap(new LinkedHashMap<>(signers));
  }

  /**
   * Applies every setting to a builder.
   *
   * @param builder the builder
   * @throws BullaConfigurationException naming the entry and setting at fault, never a value
   */
  void applyTo(BullaBuilder builder) {
    if (keys.isEmpty()) {
      throw new BullaConfigurationException(
          "bulla.keys: no key is configured; add one as bulla.keys.<name> with alg, kid and the"
              + " material its alg needs (secret for LOCAL-HKDF-SHA256)");
    }
    Optional.ofNullable(deployment).ifPresent(builder::deployment);
    if (openOnly) {
      builder.openOnly();
    }
    seal.applyTo(builder);
    keys.forEach((name, key) -> builder.key(key.toConfig(name)));
    signers.forEach((name, signer) -> builder.signer(signer.toConfig(name)));
    allow.ciphers().forEach(builder::allowCipher);
    forbid.applyTo(builder);
  }

  private static void put(Map<String, String> settings, String name, String value) {
    if (value != null) {
      settings.put(name, value);
    }
  }

  private static String required(String label, String setting, String value) {
    if (value == null) {
      throw new BullaConfigurationException(label + setting + " is required");
    }
    return resolved(label, setting, value);
  }

  /**
   * Spring leaves a placeholder whose environment variable or property is unset in the value as
   * written, which would otherwise surface as a confusing "not valid base64" or, for an id, be
   * silently accepted. The message names the setting, never the value or the placeholder.
   */
  static String resolved(String label, String setting, String value) {
    if (value.contains("${")) {
      throw new BullaConfigurationException(
          label
              + setting
              + " still contains an unresolved ${...} placeholder: check that the environment"
              + " variable or property it names is set");
    }
    return value;
  }

  /**
   * What new envelopes use.
   *
   * @param cipher The data cipher for new envelopes: AES-256-GCM-SHA256 (the default),
   *     AES-256-GCM-SHA384, ChaCha20-Poly1305-SHA256, or an add-on cipher's id. It must be allowed
   *     by allow.ciphers.
   * @param keys The entry names of the keys every new envelope gets a slot for, at most 8, all
   *     active; the first is the primary. Defaults to the only active key when there is exactly
   *     one. An empty list is the same as leaving it unset; use open-only for a service that never
   *     seals.
   * @param signer The entry name of the signer that signs new envelopes. Required when a sealing
   *     key requires signatures.
   */
  public record Seal(String cipher, @DefaultValue List<String> keys, String signer) {

    /** Copies the key names. */
    public Seal {
      keys = List.copyOf(keys);
    }

    void applyTo(BullaBuilder builder) {
      Optional.ofNullable(cipher).ifPresent(builder::sealCipher);
      if (!keys.isEmpty()) {
        builder.sealKeys(keys.toArray(String[]::new));
      }
      Optional.ofNullable(signer).ifPresent(builder::sealSigner);
    }
  }

  /**
   * One key of the allowlist. {@code alg}, {@code kid}, {@code state}, {@code signatures} and
   * {@code equivalents} are Bulla's; every other setting belongs to the key's backend and is passed
   * to it under its dashed name. Settings for an add-on backend go under {@code extra}.
   *
   * @param alg The key-wrapping algorithm: LOCAL-HKDF-SHA256, LOCAL-HKDF-SHA384, ML-KEM-768-SHA256,
   *     ML-KEM-1024-SHA256, ML-KEM-1024-SHA384, AWS-KMS-AES-256-GCM-SHA256,
   *     AWS-KMS-AES-256-GCM-SHA384, GCP-KMS-AES-256-GCM-SHA256, GCP-KMS-AES-256-GCM-SHA384,
   *     AZURE-KV-AES-256-GCM-SHA256, AZURE-KV-AES-256-GCM-SHA384, OPENBAO-AES-256-GCM-SHA256,
   *     OPENBAO-AES-256-GCM-SHA384, OPENBAO-CHACHA20-POLY1305-SHA256, PKCS11-SP800-108-HMAC-SHA256,
   *     PKCS11-SP800-108-HMAC-SHA384 or an add-on's id. The module that provides it must be
   *     present.
   * @param kid The key id stored in every envelope this key seals. Required, explicit and
   *     permanent: never change it.
   * @param state active (may seal) or decrypt-only (opens, never seals, always reported stale in a
   *     sealing configuration).
   * @param signatures required or optional: whether envelopes opened by this key must be signed.
   *     Defaults to required for ML-KEM keys (and any wrapper that seals with a public key) and
   *     optional for the rest.
   * @param equivalents AWS-KMS-AES-256-GCM-* only: other key ARNs of the same multi-Region key
   *     whose slots this entry also opens.
   * @param secret LOCAL-HKDF-SHA256 and LOCAL-HKDF-SHA384: the 32-byte master key, base64. Held as
   *     a String, which cannot be wiped from memory.
   * @param publicKey ML-KEM: the raw FIPS 203 encapsulation key, base64.
   * @param privateKey ML-KEM: the PKCS#8 private key the JDK produces, base64. X-Wing and HQC: the
   *     32-byte seed, base64. Omit on writer-only services.
   * @param privateKeyRef ML-KEM or X-Wing: a private key held outside the process, in place of
   *     private-key, such as the key ARN of an AWS KMS ML-KEM key (with bulla-aws-kms) or the key
   *     version name of a Cloud KMS ML-KEM or X-Wing one (with bulla-gcp-kms). Slots are unchanged
   *     and only decapsulation happens there.
   * @param callAs AWS-KMS-AES-256-GCM-*: the key ARN or alias ARN that Bulla calls; its Region
   *     picks the endpoint. Defaults to the kid.
   * @param key OPENBAO-*: the Transit key, as mount/keys/name, such as transit/keys/orders. The
   *     server and the login are bulla.openbao.*, shared by every OpenBao key.
   * @param library PKCS11-SP800-108-HMAC-*: the HSM vendor's PKCS#11 library file.
   * @param slot PKCS11-SP800-108-HMAC-*: the PKCS#11 slot id of the token, a decimal number.
   * @param keyLabel PKCS11-SP800-108-HMAC-*: the label (CKA_LABEL) of the HMAC key on the token.
   * @param pin PKCS11-SP800-108-HMAC-*: the token's user PIN. Never logged or shown.
   * @param extra Settings for an add-on backend, passed to it by name as written. Use the bracket
   *     form for names with dots or capitals, such as extra[my.setting]. A list is passed as one
   *     comma-separated setting, so its elements may not contain commas. A name ending in a dot and
   *     digits is read as a list element, so it must be part of a list numbered from 0 without gaps
   *     or repeats.
   */
  public record Key(
      String alg,
      String kid,
      @DefaultValue("active") KeyState state,
      SignaturePolicy signatures,
      @DefaultValue List<String> equivalents,
      String secret,
      String publicKey,
      String privateKey,
      String privateKeyRef,
      String callAs,
      String key,
      String library,
      String slot,
      String keyLabel,
      String pin,
      @DefaultValue Map<String, String> extra) {

    /** A list element as Spring binds it into a map: the list's name, a dot and the index. */
    private static final Pattern ELEMENT = Pattern.compile("(.+)\\.(\\d{1,9})");

    /** Copies the equivalents and the extra settings; absent ones are empty. */
    public Key {
      equivalents = equivalents == null ? List.of() : List.copyOf(equivalents);
      extra = extra == null ? Map.of() : Map.copyOf(extra);
    }

    /**
     * The key as the builder takes it.
     *
     * @param name the entry name
     * @return the key
     * @throws BullaConfigurationException if alg or kid is missing, or a setting is given both
     *     directly and under extra
     */
    public KeyConfig toConfig(String name) {
      var label = "key '" + name + "': ";
      return new KeyConfig(
          name,
          required(label, "alg", alg),
          required(label, "kid", kid),
          state,
          Optional.ofNullable(signatures),
          equivalents,
          KeySettings.of(settings(label)));
    }

    private Map<String, String> settings(String label) {
      var settings = direct();
      folded(label)
          .forEach((setting, value) -> {
            if (settings.putIfAbsent(setting, value) != null) {
              throw new BullaConfigurationException(
                  label + "setting " + setting + " is set both directly and under extra");
            }
          });
      settings.forEach((setting, value) -> resolved(label, setting, value));
      return settings;
    }

    /**
     * The extra settings, with each list (bound as {@code name.0}, {@code name.1}, ...) folded into
     * one comma-separated setting in index order, as {@code KeySettings.list} reads it.
     */
    private Map<String, String> folded(String label) {
      var settings = new TreeMap<String, String>();
      var lists = new TreeMap<String, TreeMap<Integer, String>>();
      extra.forEach((setting, value) -> {
        var element = ELEMENT.matcher(setting);
        if (!element.matches()) {
          settings.put(setting, value);
        } else if (lists
                .computeIfAbsent(element.group(1), _ -> new TreeMap<>())
                .putIfAbsent(Integer.parseInt(element.group(2)), value)
            != null) {
          throw extraError(label, element.group(1), "has two entries for one list index");
        }
      });
      lists.forEach((setting, elements) -> {
        checkList(label, setting, elements);
        if (settings.putIfAbsent(setting, String.join(",", elements.values())) != null) {
          throw extraError(label, setting, "is set both as a value and as a list");
        }
      });
      return settings;
    }

    /**
     * A name ending in a dot and digits can't be told apart from a list element once bound, so it
     * is accepted only as part of a whole list, numbered from 0 without gaps.
     */
    private static void checkList(String label, String setting, TreeMap<Integer, String> elements) {
      if (elements.lastKey() != elements.size() - 1) {
        throw extraError(
            label,
            setting,
            "has names ending in .<digits> that are not a list numbered from 0 without gaps");
      }
      if (elements.values().stream().anyMatch(value -> value.contains(","))) {
        throw extraError(label, setting, "has a list element that contains a comma");
      }
    }

    private static BullaConfigurationException extraError(
        String label, String setting, String problem) {
      return new BullaConfigurationException(label + "extra setting " + setting + " " + problem);
    }

    /** The backend settings Bulla names, under their dashed names; absent ones left out. */
    private Map<String, String> direct() {
      var settings = new TreeMap<String, String>();
      put(settings, "secret", secret);
      put(settings, PUBLIC_KEY, publicKey);
      put(settings, PRIVATE_KEY, privateKey);
      put(settings, PRIVATE_KEY_REF, privateKeyRef);
      put(settings, "call-as", callAs);
      put(settings, "key", key);
      put(settings, "library", library);
      put(settings, "slot", slot);
      put(settings, "key-label", keyLabel);
      put(settings, "pin", pin);
      return settings;
    }

    /** Names the settings present, never their values. */
    @Override
    public String toString() {
      return "Key[alg="
          + alg
          + ", kid="
          + kid
          + ", state="
          + state
          + ", signatures="
          + signatures
          + ", equivalents="
          + equivalents
          + ", settings="
          + direct().keySet()
          + ", extra="
          + new TreeMap<>(extra).keySet()
          + "]";
    }
  }

  /**
   * A trusted writer. Both keys are base64 in the scheme's own encoding: for ML-DSA, the raw FIPS
   * 204 public key and the 32-byte private seed.
   *
   * @param sid The signer id stored in signed envelopes. Explicit and permanent, like kid.
   * @param alg The signature scheme: ML-DSA-44, ML-DSA-65 (the usual choice), ML-DSA-87 or an
   *     add-on scheme's id.
   * @param publicKey The verification key, base64.
   * @param privateKey The signing key, base64; only on a service that signs. Held as a String,
   *     which cannot be wiped from memory.
   * @param privateKeyRef A signing key held outside the process, in place of private-key, such as
   *     the key ARN of an AWS KMS ML-DSA key (with bulla-aws-kms) or the key version name of a
   *     Cloud KMS external-mu ML-DSA key (with bulla-gcp-kms). Signatures are unchanged, so
   *     verifiers need only the public key.
   */
  public record Signer(
      String sid, String alg, String publicKey, String privateKey, String privateKeyRef) {

    /**
     * The signer as the builder takes it. The decoded private key is wiped once copied.
     *
     * @param name the entry name
     * @return the signer
     * @throws BullaConfigurationException if a setting is missing or a key is not valid base64
     */
    public SignerConfig toConfig(String name) {
      var label = "signer '" + name + "': ";
      var verification = decode(label, PUBLIC_KEY, required(label, PUBLIC_KEY, publicKey));
      var signing = Optional.ofNullable(privateKey).map(value -> decode(label, PRIVATE_KEY, value));
      var ref =
          Optional.ofNullable(privateKeyRef).map(value -> resolved(label, PRIVATE_KEY_REF, value));
      try {
        return new SignerConfig(
            name,
            required(label, "sid", sid),
            required(label, "alg", alg),
            verification,
            signing,
            ref);
      } finally {
        signing.ifPresent(bytes -> Arrays.fill(bytes, (byte) 0));
      }
    }

    private static byte[] decode(String label, String setting, String value) {
      try {
        return Base64.getDecoder().decode(resolved(label, setting, value));
      } catch (IllegalArgumentException _) {
        throw new BullaConfigurationException(label + setting + " is not valid base64");
      }
    }

    /** Never shows either key. */
    @Override
    public String toString() {
      return "Signer[sid=" + sid + ", alg=" + alg + "]";
    }
  }

  /**
   * The data ciphers to allow.
   *
   * @param ciphers Data ciphers that may seal and open: exactly these, built-ins included. Unset,
   *     every built-in cipher is allowed and no add-on is. seal.cipher must be one of them; an id
   *     that no module provides is a startup error.
   */
  public record Allow(@DefaultValue List<String> ciphers) {

    /** Copies the ids. */
    public Allow {
      ciphers = List.copyOf(ciphers);
    }
  }

  /**
   * Ids refused whatever else is configured: envelopes that use them do not open.
   *
   * @param keys Forbidden keys, by kid (not entry name).
   * @param algs Forbidden key-wrapping and signature algorithms; they share one namespace.
   * @param ciphers Removed in 0.2.0: list the ciphers to keep in allow.ciphers instead. Setting it
   *     fails startup, from any property source.
   */
  public record Forbid(
      @DefaultValue List<String> keys,
      @DefaultValue List<String> algs,
      @DefaultValue List<String> ciphers) {

    /** Copies the ids. */
    public Forbid {
      keys = List.copyOf(keys);
      algs = List.copyOf(algs);
      ciphers = List.copyOf(ciphers);
    }

    // Spring's unknown-property check skips environment variables and system properties, so a
    // 0.1.0 kill switch set there would vanish silently: refuse it explicitly.
    void applyTo(BullaBuilder builder) {
      if (!ciphers.isEmpty()) {
        throw new BullaConfigurationException(
            "forbid.ciphers was removed in 0.2.0; list the ciphers to keep in allow.ciphers"
                + " instead");
      }
      keys.forEach(builder::forbidKid);
      algs.forEach(builder::forbidAlg);
    }
  }

  /**
   * The crypto inventory (CBOM) that {@code /actuator/bulla/cbom} serves.
   *
   * @param includeKeyRefs Whether it lists each key's kid and any private-key-ref. These can
   *     identify a key in its key service, so turn it on only where they may be shared. Defaults to
   *     false.
   */
  public record Cbom(boolean includeKeyRefs) {}

  /**
   * The one OpenBao server that every OPENBAO-* key and every openbao: private-key-ref uses, and
   * how to log in to it. Every setting is optional: an unset one falls back to the environment
   * variable the OpenBao CLI reads, then to its default.
   *
   * @param address The server, https://host[:port] (plain http for a loopback host only). Falls
   *     back to BAO_ADDR (or VAULT_ADDR); defaults to https://127.0.0.1:8200.
   * @param namespace The namespace, sent as X-Vault-Namespace. Falls back to BAO_NAMESPACE (or
   *     VAULT_NAMESPACE); defaults to none.
   * @param caCert A PEM file of the CA certificates to trust, in place of the JDK's trust store.
   *     Falls back to BAO_CACERT (or VAULT_CACERT); defaults to the JDK's trust store.
   * @param token Token auth: the token. Falls back to BAO_TOKEN (or VAULT_TOKEN) when no other
   *     login is configured. Held as a String, which cannot be wiped from memory.
   * @param tokenFile Token auth: a file holding the token, re-read when it changes, in place of
   *     token.
   * @param auth Logging in with AppRole or Kubernetes instead of a token.
   */
  public record OpenBao(
      String address,
      String namespace,
      String caCert,
      String token,
      String tokenFile,
      @DefaultValue Login auth) {

    /** Names the settings present, never their values. */
    @Override
    public String toString() {
      var settings = new TreeMap<String, String>();
      put(settings, "address", address);
      put(settings, "namespace", namespace);
      put(settings, "ca-cert", caCert);
      put(settings, "token", token);
      put(settings, "token-file", tokenFile);
      return "OpenBao[settings=" + settings.keySet() + ", auth=" + auth + "]";
    }
  }

  /**
   * How to log in to OpenBao when not with a token.
   *
   * @param method token (the default), approle or kubernetes.
   * @param mount approle and kubernetes: the auth mount path. Defaults to approle or kubernetes.
   * @param roleId approle: the role id.
   * @param secretId approle: the secret id. Set this or secret-id-file.
   * @param secretIdFile approle: a file holding the secret id, re-read on each login.
   * @param role kubernetes: the role.
   * @param serviceAccountTokenFile kubernetes: the service account token file, re-read on each
   *     login. Defaults to /var/run/secrets/kubernetes.io/serviceaccount/token.
   */
  public record Login(
      String method,
      String mount,
      String roleId,
      String secretId,
      String secretIdFile,
      String role,
      String serviceAccountTokenFile) {

    /** Names the settings present, never their values. */
    @Override
    public String toString() {
      var settings = new TreeMap<String, String>();
      put(settings, "mount", mount);
      put(settings, "role-id", roleId);
      put(settings, "secret-id", secretId);
      put(settings, "secret-id-file", secretIdFile);
      put(settings, "role", role);
      put(settings, "service-account-token-file", serviceAccountTokenFile);
      return "Login[method=" + method + ", settings=" + settings.keySet() + "]";
    }
  }
}
