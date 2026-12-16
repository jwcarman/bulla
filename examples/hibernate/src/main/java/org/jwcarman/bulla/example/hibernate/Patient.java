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

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import org.hibernate.annotations.TenantId;
import org.hibernate.envers.Audited;
import org.jwcarman.bulla.hibernate.Sealed;
import org.jwcarman.jpa.entity.BaseEntity;

/**
 * A patient of one clinic. The SSN is sealed, bound to this row's id and clinic: a copy moved to
 * another row or clinic won't open. Columns sealed without {@code writtenBy} need at least 512
 * characters.
 */
@Entity
@Audited
public class Patient extends BaseEntity {

  @TenantId private String clinic;

  private String name;

  @Sealed("patient.ssn")
  @Column(length = 1000)
  private String ssn;

  /** For Hibernate. */
  protected Patient() {}

  /**
   * Admits a patient to the current clinic.
   *
   * @param name the patient's name
   * @param ssn the patient's SSN
   */
  public Patient(String name, String ssn) {
    this.name = name;
    this.ssn = ssn;
  }

  /**
   * The patient's name.
   *
   * @return the name
   */
  public String getName() {
    return name;
  }

  /**
   * The patient's SSN, opened when the patient was loaded.
   *
   * @return the SSN
   */
  public String getSsn() {
    return ssn;
  }

  /**
   * Corrects the patient's SSN; Envers keeps the old one in the patient's history, sealed.
   *
   * @param ssn the corrected SSN
   */
  public void correctSsn(String ssn) {
    this.ssn = ssn;
  }
}
