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

import java.util.List;
import java.util.UUID;
import org.jwcarman.bulla.hibernate.RefreshBatch;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** The patient API. Every request names its clinic in the {@code X-Clinic} header. */
@RestController
@RequestMapping("/patients")
public class PatientController {

  private final PatientService service;

  PatientController(PatientService service) {
    this.service = service;
  }

  /**
   * Admits a patient.
   *
   * @param patient the patient
   * @return the admitted patient
   */
  @PostMapping
  public PatientView admit(@RequestBody NewPatient patient) {
    return service.admit(patient);
  }

  /**
   * Finds a patient of the clinic.
   *
   * @param id the patient's id
   * @return the patient, or 404 if the clinic has none with that id
   */
  @GetMapping("/{id}")
  public ResponseEntity<PatientView> find(@PathVariable UUID id) {
    return ResponseEntity.of(service.find(id));
  }

  /**
   * Corrects a patient's SSN.
   *
   * @param id the patient's id
   * @param ssn the corrected SSN, as plain text
   * @return the patient, or 404 if the clinic has none with that id
   */
  @PutMapping(path = "/{id}/ssn", consumes = MediaType.TEXT_PLAIN_VALUE)
  public ResponseEntity<PatientView> correctSsn(@PathVariable UUID id, @RequestBody String ssn) {
    return ResponseEntity.of(service.correctSsn(id, ssn));
  }

  /**
   * A patient's history, from Envers, with each SSN opened.
   *
   * @param id the patient's id
   * @return the revisions, oldest first, or 404 if the clinic has no patient with that id
   */
  @GetMapping("/{id}/history")
  public ResponseEntity<List<PatientRevision>> history(@PathVariable UUID id) {
    return ResponseEntity.of(service.history(id));
  }

  /**
   * Refreshes one batch of the clinic's sealed SSNs: the first, or the one after the previous
   * batch's {@code after}.
   *
   * @param after the previous batch's {@code after}, or none for the first batch
   * @return what the batch did, and where the next one starts
   */
  @PostMapping("/refresh")
  public RefreshBatch refresh(@RequestParam(required = false) UUID after) {
    return after == null ? service.refresh() : service.refresh(after);
  }
}
