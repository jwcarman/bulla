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
package org.jwcarman.bulla.example.hibernate;

import java.util.Map;
import org.hibernate.cfg.MultiTenancySettings;
import org.hibernate.context.spi.CurrentTenantIdentifierResolver;
import org.springframework.boot.hibernate.autoconfigure.HibernatePropertiesCustomizer;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/**
 * The current clinic, from the request's {@code X-Clinic} header. Hibernate stores it in every
 * patient's {@code clinic} column and filters every query by it; bulla-hibernate binds each sealed
 * SSN to it.
 */
@Component
public class ClinicResolver
    implements CurrentTenantIdentifierResolver<String>, HibernatePropertiesCustomizer {

  static final String HEADER = "X-Clinic";

  /** Created by Spring. */
  public ClinicResolver() {
    // Nothing to set up.
  }

  @Override
  public String resolveCurrentTenantIdentifier() {
    if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes request) {
      var clinic = request.getRequest().getHeader(HEADER);
      if (clinic != null && !clinic.isBlank()) {
        return clinic;
      }
    }
    throw new IllegalStateException("No clinic: send the " + HEADER + " header");
  }

  @Override
  public boolean validateExistingCurrentSessions() {
    return true;
  }

  @Override
  public void customize(Map<String, Object> properties) {
    properties.put(MultiTenancySettings.MULTI_TENANT_IDENTIFIER_RESOLVER, this);
  }
}
