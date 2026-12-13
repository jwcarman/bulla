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
package org.jwcarman.bulla.example.pqintake.intake;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.IOException;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.example.pqintake.SubmissionStore;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * Takes a submission, seals it under its own id and stores it. Sealing needs only the ML-KEM public
 * key; the intake also signs, so the reader can tell its envelopes from anyone else's. There is no
 * endpoint that reads: the intake has no key that could.
 */
@RestController
class IntakeController {

  private final Bulla bulla;
  private final SubmissionStore store;

  IntakeController(Bulla bulla, SubmissionStore store) {
    this.bulla = bulla;
    this.store = store;
  }

  /**
   * {@code {"text": "..."}} to {@code {"id": 1}}; 400 if the text is missing or blank. A JSON body,
   * which a form on another site can't send.
   */
  @PostMapping("/submissions")
  ResponseEntity<Receipt> submit(@RequestBody Submission submission) throws IOException {
    String text = submission.text();
    if (text == null || text.isBlank()) {
      return ResponseEntity.badRequest().build();
    }
    byte[] plaintext = text.getBytes(UTF_8);
    long id = store.add(n -> Envelope.toText(bulla.seal(plaintext, SubmissionStore.context(n))));
    return ResponseEntity.status(HttpStatus.CREATED).body(new Receipt(id));
  }

  record Submission(String text) {}

  record Receipt(long id) {}
}
