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
package org.jwcarman.bulla.config;

import java.util.List;
import java.util.Objects;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.BullaBuilder;
import org.jwcarman.bulla.Header;
import org.jwcarman.bulla.refresh.StaleListener;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeyWrapper;

/**
 * What a {@link Bulla} instance uses, already redacted: the one model behind both the startup
 * summary that {@link BullaBuilder#build()} logs and {@link Bulla#summary()}, so neither can show
 * something the other leaves out.
 *
 * <p>It never holds a secret or anything derived from one: no master key, private key, seed or
 * credential, and no hash or fingerprint of one. Public keys appear only as a short fingerprint
 * ({@code sha256:} and the first 8 and last 4 hex characters of SHA-256 over the raw key). Each
 * key's backend details come from {@link KeyWrapper#describe(KeyRef)}. Forbidden key ids are
 * counted, not listed, since an id can be a full AWS key ARN.
 *
 * <p>Every string is held raw, as configured or as the wrapper reported it. A view escapes it for
 * its own medium: the startup summary escapes control, format and separator characters and quotes
 * free text, and JSON serialization does its own escaping. The {@code toString()} of this record
 * and of its nested records is raw too, so never log it as is: a configured name or a wrapper's
 * description could then start a line or forge a field. Log the startup summary, or serialize to
 * JSON. Build it once and share it: the configuration it describes never changes.
 *
 * @param header the deployment, the mode and the seal settings
 * @param keys one entry per configured key, in configuration order
 * @param signers one entry per key of each identity: signer identities first, then verifier
 *     identities, each in configuration order with its keys in order
 * @param restrictions the allow and forbid lists
 */
public record ConfigurationSummary(
    Header header, List<Key> keys, List<Signer> signers, Restrictions restrictions) {

  /** The longest description kept from {@link KeyWrapper#describe(KeyRef)}, in code points. */
  public static final int MAX_DESCRIPTION_LENGTH = 256;

  /**
   * Checks every part and copies the lists.
   *
   * @param header the deployment, the mode and the seal settings
   * @param keys one entry per configured key, in configuration order
   * @param signers one entry per key of each identity, signers first, in configuration order
   * @param restrictions the allow and forbid lists
   * @throws NullPointerException naming the part that is {@code null}
   */
  public ConfigurationSummary {
    Objects.requireNonNull(header, "header");
    keys = List.copyOf(Objects.requireNonNull(keys, "keys"));
    signers = List.copyOf(Objects.requireNonNull(signers, "signers"));
    Objects.requireNonNull(restrictions, "restrictions");
  }

  /**
   * The deployment, the mode, the seal settings and what happens to stale reads.
   *
   * @param deployment the deployment name, raw; empty when none is set
   * @param mode {@code sealing} or {@code open-only}
   * @param cipher the data cipher id for new envelopes; {@code null} when open-only
   * @param frameSize the frame size for new envelopes; {@code null} when open-only
   * @param staleReads {@code logged}, {@code reported to <listener class>}, {@code ignored}, or
   *     {@code not measured (open-only)}; see {@link StaleListener}
   */
  public record Header(
      String deployment, String mode, String cipher, Integer frameSize, String staleReads) {}

  /**
   * One configured key.
   *
   * @param name the key's name
   * @param role {@code seal} (it gets a slot in every new envelope), {@code open}, {@code
   *     decrypt-only} or {@code forbidden}
   * @param alg the key algorithm id
   * @param signatures the signature policy in force: {@code required} or {@code optional}
   * @param description what the key's wrapper reports, raw but cut to its first {@value
   *     ConfigurationSummary#MAX_DESCRIPTION_LENGTH} code points; empty when it reports nothing,
   *     and {@code null} when asking it failed
   */
  public record Key(String name, String role, String alg, String signatures, String description) {}

  /**
   * One key of a configured identity.
   *
   * @param identity the name of the identity that owns the key
   * @param section {@code signers} (an identity this service signs as) or {@code verifiers} (one
   *     whose signatures it accepts)
   * @param role {@code seal} (the signing key of the identity that signs new envelopes), {@code
   *     sign} (the signing key of another signer identity), {@code earlier} (an earlier key of a
   *     signer identity: its values are signer-stale and re-signed with the signing key), {@code
   *     verify} (a key of a verifier identity) or {@code forbidden} (its alg is forbidden)
   * @param sid the signer id
   * @param alg the signature scheme id
   * @param publicKey the public key's fingerprint
   */
  public record Signer(
      String identity, String section, String role, String sid, String alg, String publicKey) {}

  /**
   * The allow and forbid lists, each sorted.
   *
   * @param allowCiphers the data ciphers allowed, as configured; empty when unset, which allows
   *     every built-in cipher and no add-on
   * @param forbiddenKeys how many key ids are forbidden; the ids are never shown
   * @param forbidAlgs the forbidden key and signature algorithm ids
   */
  public record Restrictions(
      List<String> allowCiphers, int forbiddenKeys, List<String> forbidAlgs) {

    /**
     * Checks and copies the lists.
     *
     * @param allowCiphers the data ciphers allowed, as configured; empty when unset
     * @param forbiddenKeys how many key ids are forbidden; the ids are never shown
     * @param forbidAlgs the forbidden key and signature algorithm ids
     * @throws NullPointerException naming the list that is {@code null}
     */
    public Restrictions {
      allowCiphers = List.copyOf(Objects.requireNonNull(allowCiphers, "allowCiphers"));
      forbidAlgs = List.copyOf(Objects.requireNonNull(forbidAlgs, "forbidAlgs"));
    }
  }
}
