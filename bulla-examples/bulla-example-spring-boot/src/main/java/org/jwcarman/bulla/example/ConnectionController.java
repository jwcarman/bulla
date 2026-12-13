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

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
class ConnectionController {

  record NewConnection(String provider, String accessToken) {}

  record ConnectionCreated(long id) {}

  record AccessToken(String accessToken) {}

  private final ConnectionService connections;

  ConnectionController(ConnectionService connections) {
    this.connections = connections;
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
  ResponseEntity<AccessToken> token(@PathVariable long id) {
    return ResponseEntity.of(connections.accessToken(id).map(AccessToken::new));
  }

  @PostMapping("/maintenance/refresh")
  RefreshReport refresh() {
    return connections.refreshStale();
  }
}
