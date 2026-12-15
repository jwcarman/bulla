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
package org.jwcarman.bulla.example.pqintake.reader;

import java.io.IOException;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Opened;
import org.jwcarman.bulla.Opener;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.example.pqintake.SubmissionStore;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

/**
 * Opens a stored submission under its own id. Bulla refuses, with one generic message, anything the
 * intake didn't sign, anything moved from another id, and anything altered.
 */
@RestController
class ReaderController {

  private final Opener<Long, String> opener;
  private final SubmissionStore store;

  ReaderController(Bulla bulla, SubmissionStore store) {
    this.opener = bulla.opener(SubmissionStore.SUBMISSION);
    this.store = store;
  }

  /**
   * {@code {"id": 1, "text": "...", "writer": {"identity": ..., "sid": ..., "alg": ...}}}; 404 if
   * there is no such submission, 422 if it doesn't open.
   */
  @GetMapping("/submissions/{id}")
  ResponseEntity<Read> read(@PathVariable long id) throws IOException {
    return store
        .read(id)
        .map(text -> ResponseEntity.ok(open(id, text)))
        .orElseGet(() -> ResponseEntity.notFound().build());
  }

  private Read open(long id, String text) {
    Opened<String> opened = opener.open(id, Envelope.fromText(text));
    return new Read(id, opened.value(), opened.provenance());
  }

  @ExceptionHandler(RefusedException.class)
  ResponseEntity<Refusal> refused(RefusedException e) {
    return ResponseEntity.status(HttpStatus.UNPROCESSABLE_CONTENT)
        .body(new Refusal(e.getMessage()));
  }

  /** The writer is always signed here: the reader requires it. */
  record Read(long id, String text, Provenance writer) {}

  record Refusal(String error) {}
}
