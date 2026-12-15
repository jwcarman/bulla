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

import static java.nio.charset.StandardCharsets.UTF_8;

import java.util.Objects;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.config.CbomOption;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;
import org.springframework.boot.actuate.endpoint.annotation.Selector;
import org.springframework.boot.actuate.endpoint.web.WebEndpointResponse;
import org.springframework.boot.actuate.endpoint.web.annotation.EndpointWebExtension;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.Resource;
import org.springframework.util.MimeType;

/**
 * The {@code cbom} selector of the {@code bulla} endpoint: {@code GET /actuator/bulla/cbom} serves
 * {@link Bulla#cbom the CycloneDX CBOM} as {@code application/vnd.cyclonedx+json}, the way Spring
 * Boot's own {@code sbom} endpoint serves an SBOM. It shares the endpoint's access and exposure, so
 * it needs no opt-in of its own. Any other selector is not found.
 *
 * <p>Whether the document lists key references is {@code bulla.cbom.include-key-refs}, read once at
 * startup. A request cannot change it.
 */
@EndpointWebExtension(endpoint = BullaEndpoint.class)
public class BullaEndpointWebExtension {

  private static final String CBOM = "cbom";
  private static final MimeType CYCLONEDX_JSON = MimeType.valueOf("application/vnd.cyclonedx+json");

  private final Bulla bulla;
  private final boolean includeKeyRefs;

  /**
   * Serves the CBOM of {@code bulla}.
   *
   * @param bulla the instance to describe
   * @param includeKeyRefs whether the document lists key references
   */
  public BullaEndpointWebExtension(Bulla bulla, boolean includeKeyRefs) {
    this.bulla = Objects.requireNonNull(bulla, "bulla");
    this.includeKeyRefs = includeKeyRefs;
  }

  /**
   * The CBOM.
   *
   * @param name the selector; only {@code cbom} is served
   * @return the document, or a not-found response for any other selector
   */
  @ReadOperation
  public WebEndpointResponse<Resource> cbom(@Selector String name) {
    if (!CBOM.equals(name)) {
      return new WebEndpointResponse<>(WebEndpointResponse.STATUS_NOT_FOUND);
    }
    var document = includeKeyRefs ? bulla.cbom(CbomOption.INCLUDE_KEY_REFS) : bulla.cbom();
    return new WebEndpointResponse<>(
        new ByteArrayResource(document.getBytes(UTF_8)), CYCLONEDX_JSON);
  }
}
