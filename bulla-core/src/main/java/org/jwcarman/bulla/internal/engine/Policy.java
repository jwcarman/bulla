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
package org.jwcarman.bulla.internal.engine;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.SequencedMap;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.internal.crypto.CheckedCipher;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeyWrapper;

/**
 * The validated, immutable policy of one {@code Bulla}: what new data uses, what old data may still
 * use and what is refused. The builder validates before it constructs one.
 */
public final class Policy {

  /** The refusal of an open-only instance to do anything that needs seal configuration. */
  public static final String OPEN_ONLY = "this Bulla instance is open-only";

  private final String deployment;
  private final List<KeyConfig> keys;
  private final Map<KeyConfig, KeyRef> refs;
  private final List<TrustedSigner> signers;
  private final Seal seal; // null when open-only
  private final Forbidden forbidden;
  private final Map<String, CheckedCipher> ciphers;
  private final Function<String, Optional<KeyWrapper>> wrappers;

  /**
   * Creates a policy from already validated parts.
   *
   * @param deployment the deployment name, empty when none is configured
   * @param keys the key allowlist, in order, each with the reference its wrapper is called with
   * @param signers every key of every identity, signer and verifier
   * @param seal what new envelopes use
   * @param forbidden the forbid lists
   * @param ciphers the allowed data ciphers; no other is ever used
   * @param wrappers the key wrapper for an algorithm id, whose capabilities decide a key's default
   *     signature policy and whether it may list equivalents
   */
  public Policy(
      String deployment,
      SequencedMap<KeyConfig, KeyRef> keys,
      List<TrustedSigner> signers,
      Seal seal,
      Forbidden forbidden,
      List<CheckedCipher> ciphers,
      Function<String, Optional<KeyWrapper>> wrappers) {
    this(
        deployment,
        keys,
        signers,
        forbidden,
        ciphers,
        wrappers,
        Objects.requireNonNull(seal, "seal"));
  }

  /** Every constructor ends here; {@code seal} is null for an open-only policy. */
  private Policy(
      String deployment,
      SequencedMap<KeyConfig, KeyRef> keys,
      List<TrustedSigner> signers,
      Forbidden forbidden,
      List<CheckedCipher> ciphers,
      Function<String, Optional<KeyWrapper>> wrappers,
      Seal seal) {
    this.deployment = deployment;
    this.keys = List.copyOf(keys.sequencedKeySet());
    this.refs = Map.copyOf(keys);
    this.signers = List.copyOf(signers);
    this.seal = seal;
    this.forbidden = forbidden;
    this.ciphers =
        ciphers.stream()
            .collect(Collectors.toUnmodifiableMap(CheckedCipher::id, Function.identity()));
    this.wrappers = wrappers;
  }

  /**
   * Creates the policy of an open-only instance: it opens envelopes and never seals one, so it has
   * no seal configuration. Every seal accessor, and {@link #requireSealing()}, refuses with {@link
   * IllegalStateException}.
   *
   * @param deployment the deployment name, empty when none is configured
   * @param keys the key allowlist, in order, each with the reference its wrapper is called with
   * @param signers every key of every identity, signer and verifier
   * @param forbidden the forbid lists
   * @param ciphers the allowed data ciphers; no other is ever used
   * @param wrappers the key wrapper for an algorithm id
   * @return the policy
   */
  public static Policy openOnly(
      String deployment,
      SequencedMap<KeyConfig, KeyRef> keys,
      List<TrustedSigner> signers,
      Forbidden forbidden,
      List<CheckedCipher> ciphers,
      Function<String, Optional<KeyWrapper>> wrappers) {
    return new Policy(deployment, keys, signers, forbidden, ciphers, wrappers, null);
  }

  /**
   * Returns whether this is an open-only policy, with no seal configuration.
   *
   * @return true if nothing may be sealed under it
   */
  public boolean openOnly() {
    return seal == null;
  }

  /**
   * Refuses, before anything else happens, an operation that produces an envelope under an
   * open-only policy.
   *
   * @throws IllegalStateException if this policy is open-only
   */
  public void requireSealing() {
    seal();
  }

  private Seal seal() {
    if (seal == null) {
      throw new IllegalStateException(OPEN_ONLY);
    }
    return seal;
  }

  /**
   * Finds the configured key a slot refers to: the entry with that algorithm id whose {@code kid}
   * equals the slot's, or, when its wrapper allows equivalents (such as {@code
   * AWS-KMS-AES-256-GCM-SHA256}), lists it as an equivalent. A forbidden algorithm or {@code kid}
   * never matches.
   *
   * @param alg the slot's algorithm id
   * @param kid the slot's key id
   * @return the matching entry, if any
   */
  public Optional<KeyConfig> matchSlot(String alg, String kid) {
    if (forbidden.algs().contains(alg) || forbidden.kids().contains(kid)) {
      return Optional.empty();
    }
    return keys.stream()
        .filter(key -> key.alg().equals(alg) && selectedBy(key, kid))
        .filter(key -> !forbidden.kids().contains(key.kid()))
        .findFirst();
  }

  /**
   * Returns whether a slot names a forbidden key: its algorithm or {@code kid} is forbidden, or it
   * selects a configured key (for example through an AWS equivalent) whose own {@code kid} is.
   *
   * @param alg the slot's algorithm id
   * @param kid the slot's key id
   * @return true if the slot is for a forbidden key
   */
  public boolean slotForbidden(String alg, String kid) {
    return forbidden.algs().contains(alg)
        || forbidden.kids().contains(kid)
        || keys.stream()
            .anyMatch(key ->
                key.alg().equals(alg)
                    && selectedBy(key, kid)
                    && forbidden.kids().contains(key.kid()));
  }

  /**
   * Returns whether any trusted signer is not forbidden, so that a signed envelope can verify.
   *
   * @return true if some signer can verify a signature
   */
  public boolean hasTrustedSigner() {
    return signers.stream().anyMatch(signer -> !signerForbidden(signer));
  }

  /** Returns whether a signer is refused by its algorithm. */
  private boolean signerForbidden(TrustedSigner signer) {
    return forbidden.algs().contains(signer.alg());
  }

  private boolean selectedBy(KeyConfig key, String kid) {
    return key.kid().equals(kid) || (allowsEquivalents(key) && key.equivalents().contains(kid));
  }

  private boolean allowsEquivalents(KeyConfig key) {
    return wrappers.apply(key.alg()).map(KeyWrapper::allowsEquivalents).orElse(false);
  }

  /**
   * Returns the reference a configured key's wrapper is called with, built once at startup with the
   * key's private key holder resolved.
   *
   * @param key one of this policy's keys
   * @return its reference
   * @throws IllegalArgumentException if the key is not one of this policy's keys
   */
  public KeyRef keyRef(KeyConfig key) {
    var ref = refs.get(key);
    if (ref == null) {
      throw new IllegalArgumentException(
          "key '" + key.name() + "' is not one of this policy's keys");
    }
    return ref;
  }

  /**
   * Returns the keys every new envelope gets a slot for.
   *
   * @return the keys in slot order
   * @throws IllegalStateException if this policy is open-only
   */
  public List<KeyConfig> sealKeys() {
    return seal().keys();
  }

  /**
   * Returns the cipher for new envelopes.
   *
   * @return the cipher
   * @throws IllegalStateException if this policy is open-only
   */
  public CheckedCipher sealCipher() {
    return seal().cipher();
  }

  /**
   * Returns the frame size for new envelopes.
   *
   * @return the size in bytes
   * @throws IllegalStateException if this policy is open-only
   */
  public int frameSize() {
    return seal().frameSize();
  }

  /**
   * Returns the signer for new envelopes.
   *
   * @return the signer, or empty when new envelopes are unsigned
   * @throws IllegalStateException if this policy is open-only
   */
  public Optional<TrustedSigner> sealSigner() {
    return seal().signer();
  }

  /**
   * Returns the trusted signer with a signer id, unless it is forbidden.
   *
   * @param sid the signer id from an envelope
   * @return the signer
   */
  public Optional<TrustedSigner> trustedSigner(String sid) {
    return signers.stream()
        .filter(signer -> signer.sid().equals(sid))
        .filter(signer -> !signerForbidden(signer))
        .findFirst();
  }

  /**
   * Returns the key a signer identity signs with: the one key of that identity holding private
   * material. Startup refuses a signer identity whose signing key is forbidden.
   *
   * @param identity the name of an identity
   * @return the signing key, or empty when no signer identity has that name (a verifier identity
   *     has none)
   */
  public Optional<TrustedSigner> signingKeyOf(String identity) {
    return signers.stream()
        .filter(signer -> signer.identity().equals(identity))
        .filter(signer -> signer.signerIdentity() && signer.signingKey())
        .findFirst();
  }

  /**
   * Returns whether an identity, signer or verifier, of this name is configured, whether or not its
   * keys are forbidden.
   *
   * @param identity the name of an identity
   * @return true if it is configured in either section
   */
  public boolean hasIdentity(String identity) {
    return signers.stream().anyMatch(signer -> signer.identity().equals(identity));
  }

  /**
   * Returns the name of the identity, signer or verifier, that owns a signer id. Signer ids are
   * unique across identities, so there is at most one.
   *
   * @param sid a signer id
   * @return the identity's name, or empty when no configured key has that sid
   */
  public Optional<String> identityOf(String sid) {
    return signers.stream()
        .filter(signer -> signer.sid().equals(sid))
        .map(TrustedSigner::identity)
        .findFirst();
  }

  /**
   * Returns the data cipher envelopes may use under an id, if it is allowed.
   *
   * @param id the cipher id, for example from an envelope header
   * @return the cipher, or empty when the id is unknown or not allowed
   */
  public Optional<CheckedCipher> cipher(String id) {
    return Optional.ofNullable(ciphers.get(id));
  }

  /**
   * Returns the deployment name bound into signatures.
   *
   * @return the name, empty when none is configured
   */
  public String deployment() {
    return deployment;
  }

  /**
   * Returns whether envelopes opened by a key must be signed; see {@link #signatures(KeyConfig,
   * KeyWrapper)}.
   *
   * @param key a configured key
   * @return the signature policy
   */
  public SignaturePolicy signaturesFor(KeyConfig key) {
    return signatures(key, wrappers.apply(key.alg()).orElse(null));
  }

  /**
   * Returns the signature policy in force for a key: its own setting, else {@code REQUIRED} when
   * its wrapper seals with a public key ({@link KeyWrapper#sealsWithPublicKey()}, as ML-KEM does)
   * and {@code OPTIONAL} otherwise. A key with no wrapper fails closed, to {@code REQUIRED}.
   *
   * @param key a configured key
   * @param wrapper the key's wrapper, or null if none is loaded
   * @return the signature policy
   */
  public static SignaturePolicy signatures(KeyConfig key, KeyWrapper wrapper) {
    boolean publicKey = wrapper == null || wrapper.sealsWithPublicKey();
    return key.signatures().orElse(publicKey ? SignaturePolicy.REQUIRED : SignaturePolicy.OPTIONAL);
  }
}
