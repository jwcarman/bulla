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

import java.util.Optional;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Opened;
import org.jwcarman.bulla.Staleness.Fix;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Connections to third-party APIs. Each access token is sealed under a context naming its row, so a
 * sealed token copied onto another row does not open.
 */
@Service
public class ConnectionService {

  private final JdbcClient jdbc;
  private final Bulla bulla;

  ConnectionService(JdbcClient jdbc, Bulla bulla) {
    this.jdbc = jdbc;
    this.bulla = bulla;
  }

  /** Binds a token to the connection row it belongs to. */
  private static Context context(long id) {
    return Context.of("connection", String.valueOf(id));
  }

  /**
   * Stores a new connection. The row is inserted first so its id exists, then the token is sealed
   * under that id and stored.
   */
  @Transactional
  public long create(String provider, String accessToken) {
    KeyHolder keys = new GeneratedKeyHolder();
    jdbc.sql("insert into connection (provider) values (:provider)")
        .param("provider", provider)
        .update(keys);
    long id = keys.getKeyAs(Long.class);
    store(id, bulla.seal(accessToken.getBytes(UTF_8), context(id)));
    return id;
  }

  /** Opens a connection's token; empty if there is no such connection. */
  public Optional<String> accessToken(long id) {
    return jdbc.sql("select access_token from connection where id = :id")
        .param("id", id)
        .query(String.class)
        .optional()
        .map(text -> bulla.open(Envelope.fromText(text), context(id)))
        .map(opened -> new String(opened.bytes(), UTF_8));
  }

  /**
   * Moves every token whose staleness report asks for a rewrap onto the current sealing keys. Only
   * the key layer changes: the sealed token itself is not re-encrypted.
   */
  public RewrapReport rewrapStale() {
    var rows = jdbc.sql("select id, access_token from connection").query(Row.class).list();
    int rewrapped = 0;
    for (Row row : rows) {
      byte[] envelope = Envelope.fromText(row.accessToken());
      Context ctx = context(row.id());
      Opened opened = bulla.open(envelope, ctx);
      if (opened.staleness().fix() == Fix.REWRAP) {
        store(row.id(), bulla.rewrap(envelope, ctx));
        rewrapped++;
      }
    }
    return new RewrapReport(rows.size(), rewrapped);
  }

  private void store(long id, byte[] envelope) {
    jdbc.sql("update connection set access_token = :token where id = :id")
        .param("token", Envelope.toText(envelope))
        .param("id", id)
        .update();
  }

  private record Row(long id, String accessToken) {}
}
