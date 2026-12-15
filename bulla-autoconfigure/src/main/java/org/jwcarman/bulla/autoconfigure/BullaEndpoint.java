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

import java.util.List;
import java.util.Objects;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.config.ConfigurationSummary;
import org.jwcarman.bulla.config.ConfigurationSummary.Header;
import org.jwcarman.bulla.config.ConfigurationSummary.Key;
import org.jwcarman.bulla.config.ConfigurationSummary.Restrictions;
import org.jwcarman.bulla.config.ConfigurationSummary.Signer;
import org.springframework.boot.actuate.endpoint.Access;
import org.springframework.boot.actuate.endpoint.OperationResponseBody;
import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;

/**
 * The read-only {@code bulla} actuator endpoint: what the application's {@link Bulla} uses, as the
 * same redacted {@link ConfigurationSummary} the startup summary is rendered from. It never shows a
 * secret or anything derived from one.
 *
 * <p>Its default access is {@link Access#NONE}. Using it takes two opt-ins: {@code
 * management.endpoint.bulla.access=read-only} and {@code bulla} in {@code
 * management.endpoints.web.exposure.include}. It has no write or delete operation. What it shows
 * still helps an attacker plan, so keep it on the management port or behind Spring Security.
 */
@Endpoint(id = "bulla", defaultAccess = Access.NONE)
public class BullaEndpoint {

  private final Bulla bulla;

  /**
   * Describes {@code bulla}.
   *
   * @param bulla the instance to describe
   */
  public BullaEndpoint(Bulla bulla) {
    this.bulla = Objects.requireNonNull(bulla, "bulla");
  }

  /**
   * What the instance uses.
   *
   * @return the redacted configuration
   */
  @ReadOperation
  public ConfigurationDescriptor configuration() {
    var summary = bulla.summary();
    return new ConfigurationDescriptor(
        summary.header(), summary.keys(), summary.signers(), summary.restrictions());
  }

  /**
   * The endpoint's response: the components of {@link ConfigurationSummary}, serialized by
   * Actuator's own JSON mapper.
   *
   * @param header the deployment, the mode and the seal settings
   * @param keys one entry per configured key, in configuration order
   * @param signers one entry per configured signer, in configuration order
   * @param restrictions the allow and forbid lists
   */
  public record ConfigurationDescriptor(
      Header header, List<Key> keys, List<Signer> signers, Restrictions restrictions)
      implements OperationResponseBody {}
}
