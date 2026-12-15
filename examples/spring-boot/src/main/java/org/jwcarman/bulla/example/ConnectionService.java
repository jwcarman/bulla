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

import java.util.Base64;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Opened;
import org.jwcarman.bulla.RefusedException;
import org.jwcarman.bulla.Staleness;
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

  private static final Refreshed UNCHANGED = new Refreshed(Fix.NONE, false);

  /** Replaced meanwhile: not refreshed here, so the next pass must look at it again. */
  private static final Refreshed CHANGED_MEANWHILE = new Refreshed(Fix.NONE, true);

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
        .update(keys, "id");
    long id = keys.getKeyAs(Long.class);
    overwrite(id, bulla.seal(accessToken.getBytes(UTF_8), context(id)));
    return id;
  }

  /** Opens a connection's token; empty if there is no such connection. */
  public Optional<String> accessToken(long id) {
    return open(id, id).map(opened -> new String(opened.value(), UTF_8));
  }

  /**
   * Opens connection {@code id}'s token under connection {@code contextId}'s context: only the
   * demo's "open as another record" passes two different ids, to show that it fails.
   */
  Optional<Opened<byte[]>> open(long id, long contextId) {
    return envelope(id).map(envelope -> bulla.open(envelope, context(contextId)));
  }

  /**
   * A connection's stored envelope, unopened; empty if there is no such connection. Reading parses
   * the header, so a row whose header was tampered with is refused here: it can no longer be shown
   * or tampered with again.
   */
  Optional<Envelope> envelope(long id) {
    return jdbc.sql("select access_token from connection where id = :id")
        .param("id", id)
        .query(String.class)
        .optional()
        .map(Envelope::fromText);
  }

  /** Stores an envelope as it is: a new connection's, or one the demo tampered with. */
  void overwrite(long id, Envelope envelope) {
    store(id, envelope.text());
  }

  /**
   * Stores bytes as the demo's tampering left them, in the text form's shape. A flipped byte in the
   * header leaves something {@link Envelope#fromText} refuses, which is the point of the demo, so
   * this cannot go through an {@code Envelope}.
   */
  void overwriteRaw(long id, byte[] bytes) {
    store(id, "bulla1." + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes));
  }

  private void store(long id, String text) {
    jdbc.sql("update connection set access_token = :token where id = :id")
        .param("token", text)
        .param("id", id)
        .update();
  }

  /**
   * Every connection, with whether its token opens and is current. It opens each token to find out,
   * which suits a demo's few rows.
   */
  public List<Listed> list() {
    return jdbc
        .sql("select id, provider, access_token from connection order by id")
        .query(Stored.class)
        .list()
        .stream()
        .map(row -> new Listed(row.id(), row.provider(), status(row)))
        .toList();
  }

  private String status(Stored row) {
    try {
      var opened = bulla.open(Envelope.fromText(row.accessToken()), context(row.id()));
      return opened.staleness() instanceof Staleness.Stale ? "stale" : "current";
    } catch (RefusedException _) {
      return "unreadable";
    }
  }

  /**
   * Brings every stale token up to date with the fix its staleness report names. Run it after a
   * configuration change (a new key, a decrypt-only key, a new cipher or signer) until it reports
   * nothing changed and nothing still stale; only then is an old key no longer needed.
   *
   * <p>A token that can't be opened, or whose fix Bulla refuses, fails the whole pass here so that
   * the demo fails loudly. A real job would log and skip that row, count it as still stale, and
   * keep going.
   */
  public RefreshReport refreshStale() {
    var rows = jdbc.sql("select id, access_token from connection").query(Row.class).list();
    Map<Fix, Integer> applied = new EnumMap<>(Fix.class);
    int stillStale = 0;
    for (Row row : rows) {
      Refreshed refreshed = refresh(row);
      applied.merge(refreshed.fix(), 1, Integer::sum);
      if (refreshed.stillStale()) {
        stillStale++;
      }
    }
    return new RefreshReport(
        rows.size(),
        applied.getOrDefault(Fix.REWRAP, 0),
        applied.getOrDefault(Fix.REENCRYPT, 0),
        applied.getOrDefault(Fix.RESIGN, 0),
        stillStale);
  }

  /** Applies the fix one row's staleness report names, and opens the result to see what is left. */
  Refreshed refresh(Row row) {
    Envelope envelope = Envelope.fromText(row.accessToken());
    Context ctx = context(row.id());
    Fix fix = Fix.of(bulla.open(envelope, ctx).staleness());
    Envelope updated =
        switch (fix) {
          case NONE -> envelope;
          case REWRAP -> bulla.rewrap(envelope, ctx);
          case REENCRYPT -> bulla.reencrypt(envelope, ctx);
          case RESIGN -> bulla.resign(envelope, ctx);
        };
    if (fix == Fix.NONE) {
      return UNCHANGED;
    }
    if (!replace(row, updated)) {
      return CHANGED_MEANWHILE;
    }
    return new Refreshed(fix, bulla.open(updated, ctx).staleness() instanceof Staleness.Stale);
  }

  /**
   * Stores the refreshed token only if the row still holds the one that was read. A token refreshed
   * with its provider meanwhile (a new token, sealed fresh) must not be overwritten with the old
   * one.
   */
  private boolean replace(Row row, Envelope envelope) {
    return jdbc.sql(
                "update connection set access_token = :token"
                    + " where id = :id and access_token = :old")
            .param("token", envelope.text())
            .param("id", row.id())
            .param("old", row.accessToken())
            .update()
        == 1;
  }

  /** A connection row as read for a refresh. */
  record Row(long id, String accessToken) {}

  /**
   * One connection in the list.
   *
   * @param id the connection
   * @param provider the provider's name
   * @param status {@code current}, {@code stale} (a refresh would move it on) or {@code unreadable}
   *     (it does not open)
   */
  record Listed(long id, String provider, String status) {}

  /** A connection row as read for the list. */
  record Stored(long id, String provider, String accessToken) {}

  /** What refreshing one row did. */
  record Refreshed(Fix fix, boolean stillStale) {}
}
