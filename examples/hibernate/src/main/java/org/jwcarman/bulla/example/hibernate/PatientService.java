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

import jakarta.persistence.EntityManager;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.hibernate.envers.AuditReaderFactory;
import org.jwcarman.bulla.hibernate.BullaHibernate;
import org.jwcarman.bulla.hibernate.RefreshBatch;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Admits and finds patients, and refreshes their sealed SSNs after a key rotation. */
@Service
public class PatientService {

  private static final int BATCH = 500;

  private final PatientRepository patients;
  private final EntityManager em;
  private final BullaHibernate sealed;

  PatientService(PatientRepository patients, EntityManager em, BullaHibernate sealed) {
    this.patients = patients;
    this.em = em;
    this.sealed = sealed;
  }

  /**
   * Admits a patient to the current clinic.
   *
   * @param patient the patient
   * @return the admitted patient
   */
  @Transactional
  public PatientView admit(NewPatient patient) {
    return PatientView.of(patients.save(new Patient(patient.name(), patient.ssn())));
  }

  /**
   * Finds a patient of the current clinic.
   *
   * @param id the patient's id
   * @return the patient, if the current clinic has it
   */
  @Transactional(readOnly = true)
  public Optional<PatientView> find(UUID id) {
    return patients.findById(id).map(PatientView::of);
  }

  /**
   * Corrects the SSN of a patient of the current clinic.
   *
   * @param id the patient's id
   * @param ssn the corrected SSN
   * @return the patient, if the current clinic has it
   */
  @Transactional
  public Optional<PatientView> correctSsn(UUID id, String ssn) {
    return patients
        .findById(id)
        .map(patient -> {
          patient.correctSsn(ssn);
          return PatientView.of(patient);
        });
  }

  /**
   * The history of a patient of the current clinic, oldest first, with each SSN opened.
   *
   * @param id the patient's id
   * @return the revisions, if the current clinic has the patient
   */
  @Transactional(readOnly = true)
  public Optional<List<PatientRevision>> history(UUID id) {
    // Checked through the repository, which only sees the current clinic's patients.
    if (!patients.existsById(id)) {
      return Optional.empty();
    }
    var reader = AuditReaderFactory.get(em);
    return Optional.of(
        reader.getRevisions(Patient.class, id).stream()
            .map(revision -> {
              var patient = reader.find(Patient.class, id, revision);
              return new PatientRevision(
                  revision,
                  reader.getRevisionDate(revision).toInstant(),
                  patient.getName(),
                  patient.getSsn());
            })
            .toList());
  }

  /**
   * Refreshes the first batch of the current clinic's sealed SSNs. A real service would run every
   * batch of every clinic from a scheduled job; this one leaves the sweep to whoever calls the
   * endpoint.
   *
   * @return what the batch did, and where the next one starts
   */
  @Transactional
  public RefreshBatch refresh() {
    return sealed.refresh(em, Patient.class, BATCH);
  }

  /**
   * Refreshes the next batch of the current clinic's sealed SSNs.
   *
   * @param after the previous batch's {@code after}
   * @return what the batch did, and where the next one starts
   */
  @Transactional
  public RefreshBatch refresh(Object after) {
    return sealed.refresh(em, Patient.class, after, BATCH);
  }
}
