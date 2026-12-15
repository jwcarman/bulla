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

import static java.nio.charset.StandardCharsets.UTF_8;

import java.util.HexFormat;
import java.util.List;
import org.jwcarman.bulla.Opened;
import org.jwcarman.bulla.RefusedException;
import org.jwcarman.bulla.example.ConnectionService.Listed;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
class ConnectionController {

  /**
   * The header every POST that changes data without a JSON body must carry, with the value {@code
   * 1}. A cross-site HTML form can't send a custom header, and a cross-site script can't without a
   * CORS preflight, which this application never answers; so a page on another site can't make a
   * visitor's browser refresh or tamper with anything.
   */
  static final String MARKER = "X-Bulla-Example";

  record NewConnection(String provider, String accessToken) {}

  record ConnectionCreated(long id) {}

  /**
   * An opened token and its verified writer.
   *
   * @param accessToken the token
   * @param writer who signed it, verified by opening
   */
  record OpenedToken(String accessToken, WriterView writer) {

    static OpenedToken of(Opened<byte[]> opened) {
      return new OpenedToken(new String(opened.value(), UTF_8), WriterView.of(opened.writer()));
    }
  }

  /**
   * An envelope that did not open.
   *
   * @param error Bulla's one message for every failed open
   * @param why an explanation, where the endpoint has one
   */
  record Refusal(String error, String why) {}

  private final ConnectionService connections;

  ConnectionController(ConnectionService connections) {
    this.connections = connections;
  }

  /** Every connection, and whether its token opens: current, stale or unreadable. */
  @GetMapping("/connections")
  List<Listed> list() {
    return connections.list();
  }

  @PostMapping("/connections")
  @ResponseStatus(HttpStatus.CREATED)
  ConnectionCreated create(@RequestBody NewConnection connection) {
    if (!StringUtils.hasText(connection.provider())
        || !StringUtils.hasText(connection.accessToken())) {
      throw new ResponseStatusException(
          HttpStatus.BAD_REQUEST, "provider and accessToken are required");
    }
    return new ConnectionCreated(
        connections.create(connection.provider(), connection.accessToken()));
  }

  /**
   * Opens a stored token. This endpoint exists to show opening: a real application uses the token
   * to call the provider and never returns it.
   */
  @GetMapping("/connections/{id}/token")
  ResponseEntity<OpenedToken> token(@PathVariable long id) {
    return ResponseEntity.of(connections.open(id, id).map(OpenedToken::of));
  }

  /** What a stored envelope's header says, read without a key. */
  @GetMapping("/connections/{id}/envelope")
  ResponseEntity<EnvelopeView> envelope(@PathVariable long id) {
    return ResponseEntity.of(
        connections.envelope(id).map(envelope -> EnvelopeView.of(id, envelope)));
  }

  /** A stored envelope's bytes, in hex. */
  @GetMapping("/connections/{id}/envelope/hex")
  ResponseEntity<EnvelopeBytes> hex(@PathVariable long id) {
    return ResponseEntity.of(
        connections
            .envelope(id)
            .map(envelope -> {
              byte[] bytes = envelope.bytes();
              return new EnvelopeBytes(id, bytes.length, HexFormat.of().formatHex(bytes));
            }));
  }

  @PostMapping("/maintenance/refresh")
  RefreshReport refresh(@RequestHeader(name = MARKER, required = false) String marker) {
    requireMarker(marker);
    return connections.refreshStale();
  }

  /** Refuses a request without the {@link #MARKER} header. */
  static void requireMarker(String marker) {
    if (!"1".equals(marker)) {
      throw new ResponseStatusException(
          HttpStatus.BAD_REQUEST, "send the header " + MARKER + ": 1 with this request");
    }
  }

  /**
   * A token that doesn't open, or an envelope whose header can't be read, answers 422 with Bulla's
   * one message, which never says why.
   */
  @ExceptionHandler(RefusedException.class)
  @ResponseStatus(HttpStatus.UNPROCESSABLE_CONTENT)
  Refusal refused(RefusedException e) {
    return new Refusal(e.getMessage(), null);
  }
}
