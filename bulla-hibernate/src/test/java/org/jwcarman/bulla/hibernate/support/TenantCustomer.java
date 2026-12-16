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
package org.jwcarman.bulla.hibernate.support;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import java.util.UUID;
import org.hibernate.annotations.TenantId;
import org.jwcarman.bulla.hibernate.Sealed;

/** A customer in a discriminator-tenanted table. */
@Entity
public class TenantCustomer {

  @Id private UUID id = UUID.randomUUID();

  @TenantId private String tenantId;

  private String name;

  @Sealed("tenant-customer.ssn")
  @Column(length = 1000)
  private String ssn;

  protected TenantCustomer() {}

  public TenantCustomer(String ssn) {
    this.ssn = ssn;
  }

  public TenantCustomer(String tenantId, String ssn) {
    this.tenantId = tenantId;
    this.ssn = ssn;
  }

  public UUID id() {
    return id;
  }

  public String tenantId() {
    return tenantId;
  }

  public String ssn() {
    return ssn;
  }

  public String name() {
    return name;
  }

  public void rename(String name) {
    this.name = name;
  }
}
