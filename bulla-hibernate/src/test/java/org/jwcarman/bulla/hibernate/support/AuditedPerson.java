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
import org.hibernate.envers.Audited;
import org.jwcarman.bulla.hibernate.Sealed;

/** An audited entity with two sealed fields, each with its own purpose. */
@Entity
@Audited
public class AuditedPerson {

  @Id private UUID id = UUID.randomUUID();

  @Sealed("audited-person.ssn")
  @Column(length = 1000)
  private String ssn;

  @Sealed("audited-person.tax-id")
  @Column(length = 1000)
  private String taxId;

  protected AuditedPerson() {}

  public AuditedPerson(String ssn, String taxId) {
    this.ssn = ssn;
    this.taxId = taxId;
  }

  public UUID id() {
    return id;
  }
}
