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
import jakarta.persistence.Version;
import java.util.UUID;
import org.jwcarman.bulla.hibernate.Sealed;

/** A versioned customer with two sealed fields. */
@Entity
public class VersionedCustomer {

  @Id private UUID id = UUID.randomUUID();

  @Version private long version;

  @Sealed("versioned-customer.ssn")
  @Column(length = 1000)
  private String ssn;

  @Sealed("versioned-customer.tax-id")
  @Column(length = 1000)
  private String taxId;

  protected VersionedCustomer() {}

  public VersionedCustomer(String ssn, String taxId) {
    this.ssn = ssn;
    this.taxId = taxId;
  }

  public UUID id() {
    return id;
  }

  public long version() {
    return version;
  }

  public String ssn() {
    return ssn;
  }

  public String taxId() {
    return taxId;
  }

  public void changeSsn(String ssn) {
    this.ssn = ssn;
  }
}
