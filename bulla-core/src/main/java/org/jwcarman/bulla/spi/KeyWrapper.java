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
package org.jwcarman.bulla.spi;

import java.util.ServiceLoader;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyUnusableException;

/**
 * A key backend: produces and recovers the 32-byte key-wrapping key (KWK) of one envelope slot.
 *
 * <p>Implementations are discovered with {@link ServiceLoader} or registered explicitly. Each
 * handles exactly one algorithm id. A wrapper never sees the data key, the context or the
 * plaintext: core wraps the data key itself with the KWK a wrapper returns.
 *
 * <p>Error contract: only {@link KeyServiceUnavailableException}, {@link KeyUnusableException} and
 * {@link EnvelopeOpenException} may escape {@link #newKwk} and {@link #recoverKwk}; {@link
 * #validate} may throw only {@link BullaConfigurationException} and {@link #validateFields} only
 * {@link EnvelopeOpenException}. Do not collapse every failure into {@code EnvelopeOpenException}:
 * core retries the next slot on {@code KeyServiceUnavailableException} and reports {@code
 * KeyUnusableException} distinctly. Build the first two with {@code key.name()} as the key name.
 * Messages never contain key bytes, setting values or field values.
 *
 * <p>Missing algorithms: an algorithm the wrapper needs locally that this runtime lacks (a provider
 * without it) is a {@link BullaConfigurationException} naming it. This is the one addition to the
 * contract above, and core treats it per method:
 *
 * <ul>
 *   <li>{@link #checkAvailable} and {@link #validate}: startup is refused with its message.
 *   <li>{@link #newKwk}: it reaches the caller unchanged.
 *   <li>{@link #recoverKwk} and {@link #validateFields} on open: these read fields an attacker can
 *       choose, so it reaches the caller only if {@link #checkAvailable}, which takes no arguments,
 *       also throws one, and then as that report; otherwise it is the generic open failure. Like an
 *       unusable key, it lets slot selection go on to the next slot.
 *   <li>{@link #validateFields} on the fields {@link #newKwk} just returned: core reports any
 *       exception as an {@link IllegalStateException} naming the alg.
 *   <li>{@link #canOpen}: startup is refused with "validation failed", without its message.
 *   <li>{@link #describe}: the summary shows "description unavailable" and the build goes on.
 * </ul>
 *
 * <p>Retention contract: a wrapper never keeps a call's arguments beyond the call. That covers the
 * slot's fields, the bind hash, the key material it is given or returns (the wrapped key in the
 * fields, the KWK) and anything derived from them. Caches of configuration (per {@link KeyRef}:
 * parsed settings, resolved key ids) and of the key service's own state (clients, connections) are
 * allowed; the AWS KMS and OpenBao wrappers keep such caches. Core relies on this when it lets a
 * missing algorithm through on open: {@link #checkAvailable} is given no envelope data, and a
 * wrapper that kept none has none to report.
 *
 * <p>Implementations must be thread-safe, because one instance serves every concurrent seal and
 * open.
 */
public interface KeyWrapper {

  /**
   * The single algorithm id this wrapper handles, such as {@code LOCAL-HKDF-SHA256}. It matches
   * {@link KeyRef#alg()} and is written into the envelope slot.
   *
   * @return the algorithm id
   */
  String alg();

  /**
   * The hash of this algorithm's slot suite: core derives the slot's wrap key and nonce from the
   * KWK with HKDF over it, digests the slot id with it, and computes the {@link BindHash} with it.
   * The id names it by convention ({@code -SHA256}, {@code -SHA384}). A constant of the instance,
   * never null. The wrap itself is AES-256-GCM whatever the hash.
   *
   * @return the hash
   */
  SuiteHash hash();

  /**
   * Creates a fresh KWK for a new slot.
   *
   * @param key the configured key; its {@link KeyRef#alg()} equals {@link #alg()}
   * @param bind the binding hash for the envelope being sealed; backends that can bind data to a
   *     request (such as an AWS encryption context) do so, others ignore it
   * @return the fresh 32-byte KWK, the backend fields to store in the slot, and the backend's key
   *     version if it has one
   * @throws KeyServiceUnavailableException if the backend is unreachable, throttled or otherwise
   *     temporarily failing (retryable); built with {@code key.name()}
   * @throws KeyUnusableException if the key is permanently unusable (disabled, deleted, access
   *     denied, wrong type); built with {@code key.name()}
   */
  NewKwk newKwk(KeyRef key, BindHash bind);

  /**
   * Recovers the KWK of an existing slot.
   *
   * @param key the configured key selected for the slot
   * @param fields the backend fields read from the slot; not yet validated beyond {@link
   *     #validateFields(Fields)}
   * @param bind the binding hash of the envelope being opened
   * @return the recovered KWK, the {@code kid} of the key that recovered it, and the backend's key
   *     version if it has one
   * @throws EnvelopeOpenException if the fields are malformed or the backend rejects them as
   *     authentic failures of this envelope (no detail, no cause)
   * @throws KeyServiceUnavailableException if the backend is unreachable, throttled or otherwise
   *     temporarily failing; retryable, and core falls through to the next slot; built with {@code
   *     key.name()}
   * @throws KeyUnusableException if the key is permanently unusable (disabled, deleted, access
   *     denied); built with {@code key.name()}
   */
  RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind);

  /**
   * Whether anyone holding public material can seal for this wrapper's keys, as with a KEM whose
   * public key is not secret. A slot such a key opens proves nothing about who wrote the envelope,
   * so core defaults the key's signature policy to {@code REQUIRED}, and logs a startup warning
   * when a key of such a wrapper is set to {@code OPTIONAL}. The default is {@code false}: only the
   * holder of a secret (a symmetric key, a KMS key) can seal.
   *
   * @return true if sealing needs only public material
   */
  default boolean sealsWithPublicKey() {
    return false;
  }

  /**
   * Whether a configured key of this wrapper may list equivalent key ids, other ids under which the
   * backend reports the same key (such as the replicas of an AWS KMS multi-Region key). The default
   * is {@code false}, and core refuses equivalents on such a key at startup.
   *
   * @return true if equivalents are allowed
   */
  default boolean allowsEquivalents() {
    return false;
  }

  /**
   * Whether a configured key can recover KWKs here, and so open envelopes. A key that cannot is
   * writer-only, such as an ML-KEM key configured with its public key alone: it can seal but every
   * {@link #recoverKwk} throws {@link KeyUnusableException}. An open-only configuration refuses
   * such a key at startup, since it can neither seal nor open there. The default is {@code true}.
   *
   * @param key the configured key, already accepted by {@link #validate}
   * @return false if the key is writer-only
   */
  default boolean canOpen(KeyRef key) {
    return true;
  }

  /**
   * Describes a configured key for the configuration summary: the startup summary that core logs at
   * {@code INFO} after a successful build, and {@code Bulla.configurationSummary()}, which Spring
   * Boot's {@code bulla} actuator endpoint shows. It is the key's {@code description}, after its
   * name, role, alg and signature policy. The default is empty, so a backend that does not override
   * it never shows its key ids. Override it to show the {@code kid} and backend details that are
   * not secret, such as where the key lives; leave out a {@code kid} that should not be shown in
   * full.
   *
   * <p>The text must never contain key material, a credential (token, password, secret id, role
   * id), anything derived from one (a hash or fingerprint of a secret), or a value that identifies
   * an account. A fingerprint of a public key is fine. Core cuts it to 256 code points, escapes
   * control and format characters, and quotes it in the log. It shows nothing for an empty or null
   * result, and {@code description unavailable} if this throws, with one warning naming the key
   * (never the exception's message); the build succeeds either way.
   *
   * <p>It may be called from any thread, concurrently with other calls, after the build. It must be
   * cheap and must do no I/O: answer from the settings already validated, never by calling the
   * backend. Core calls it once per key and keeps the result.
   *
   * @param key the configured key, already accepted by {@link #validate}
   * @return a short, single-line, non-secret description
   */
  default String describe(KeyRef key) {
    return "";
  }

  /**
   * Checks that every algorithm the wrapper needs locally is available in this runtime. Core calls
   * it once at startup for each key alg configuration names, before {@link #validate}. It looks the
   * algorithms up and does nothing more: no key material, no I/O, no backend call. The default
   * accepts, for a wrapper whose cryptography happens in a remote service. On open, core calls it
   * again to confirm a configuration error from {@link #recoverKwk} or {@link #validateFields}.
   *
   * <p>Throw a {@link BullaConfigurationException} naming the missing algorithm; startup refuses
   * the configuration with that message. A {@link LinkageError} (a class or native library that
   * will not link) is refused as unavailable, without its message; anything else is refused as a
   * failed check, also without its message.
   *
   * @throws BullaConfigurationException naming the missing algorithm
   */
  default void checkAvailable() {}

  /**
   * Startup check of a configured key. The default accepts everything.
   *
   * @param key the configured key
   * @throws BullaConfigurationException if the key's settings are unusable; the message names the
   *     setting and never contains its value
   */
  default void validate(KeyRef key) {}

  /**
   * Checks the exact field set and lengths of a slot before any backend call. The default accepts
   * everything.
   *
   * @param fields the backend fields read from the slot
   * @throws EnvelopeOpenException if the fields do not have the exact shape this wrapper writes
   */
  default void validateFields(Fields fields) {}
}
