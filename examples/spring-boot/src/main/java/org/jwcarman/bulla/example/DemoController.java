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
package org.jwcarman.bulla.example;

import java.util.HexFormat;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.example.ConnectionController.OpenedToken;
import org.jwcarman.bulla.example.ConnectionController.Refusal;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * DEMO ONLY: endpoints that show Bulla refusing, by misusing stored envelopes on purpose. They
 * exist in the demo profile only, under {@code /demo}; never add endpoints like these to a real
 * application.
 */
@RestController
@Profile("demo")
class DemoController {

  static final String CONTEXT_BINDING =
      "each envelope is sealed under its own record's context, purpose=connection.access-token"
          + " and connection=<id>; under any other context it fails to authenticate, so it never"
          + " opens as another record";

  /**
   * One flipped byte.
   *
   * @param id the record
   * @param offset the byte's offset in the envelope
   * @param before the byte before, in hex
   * @param after the byte after, in hex
   */
  record Tampered(long id, int offset, String before, String after) {}

  private final ConnectionService connections;

  DemoController(ConnectionService connections) {
    this.connections = connections;
  }

  /** Refused under another record's context: the refusal can name context binding as the reason. */
  private static final class OtherContext extends RuntimeException {

    private static final long serialVersionUID = 1L;

    OtherContext(RefusedException refusal) {
      super(refusal.getMessage(), null, false, false);
    }
  }

  /**
   * Opens record {@code id}'s envelope under record {@code otherId}'s context. When the two differ,
   * a refusal explains context binding; under its own context an envelope that doesn't open (one
   * tampered with, say) is refused with Bulla's message alone.
   */
  @GetMapping("/demo/connections/{id}/open-as/{otherId}")
  ResponseEntity<OpenedToken> openAs(@PathVariable long id, @PathVariable long otherId) {
    try {
      return ResponseEntity.of(connections.open(id, otherId).map(OpenedToken::of));
    } catch (RefusedException e) {
      if (id == otherId) {
        throw e;
      }
      throw new OtherContext(e);
    }
  }

  /** Flips the lowest bit of one stored byte: the last one unless {@code offset} is given. */
  @PostMapping("/demo/connections/{id}/tamper")
  ResponseEntity<Tampered> tamper(
      @PathVariable long id,
      @RequestParam(required = false) Integer offset,
      @RequestHeader(name = ConnectionController.MARKER, required = false) String marker) {
    ConnectionController.requireMarker(marker);
    return ResponseEntity.of(
        connections.envelope(id).map(envelope -> flip(id, envelope.bytes(), offset)));
  }

  private Tampered flip(long id, byte[] envelope, Integer requested) {
    int offset = requested == null ? envelope.length - 1 : requested;
    if (offset < 0 || offset >= envelope.length) {
      throw new ResponseStatusException(
          HttpStatus.BAD_REQUEST, "offset must be from 0 to " + (envelope.length - 1));
    }
    byte before = envelope[offset];
    envelope[offset] ^= 1;
    connections.overwriteRaw(id, envelope);
    return new Tampered(
        id,
        offset,
        HexFormat.of().toHexDigits(before),
        HexFormat.of().toHexDigits(envelope[offset]));
  }

  @ExceptionHandler(OtherContext.class)
  @ResponseStatus(HttpStatus.UNPROCESSABLE_CONTENT)
  Refusal refusedUnderAnotherContext(OtherContext e) {
    return new Refusal(e.getMessage(), CONTEXT_BINDING);
  }

  @ExceptionHandler(RefusedException.class)
  @ResponseStatus(HttpStatus.UNPROCESSABLE_CONTENT)
  Refusal refused(RefusedException e) {
    return new Refusal(e.getMessage(), null);
  }
}
