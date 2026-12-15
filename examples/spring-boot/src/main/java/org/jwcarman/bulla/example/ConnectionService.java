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

import java.util.Base64;
import java.util.List;
import java.util.Optional;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.Opened;
import org.jwcarman.bulla.Opener;
import org.jwcarman.bulla.Refresher;
import org.jwcarman.bulla.Sealer;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.error.RejectedWriterException;
import org.jwcarman.bulla.refresh.RefreshOutcome;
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

  /**
   * What an access token is: a string, referred to by its connection's id, and bound to that id.
   * The purpose is part of the context too, so a value of another kind never opens as a token.
   * There is no {@code writtenBy}: this application is the only writer, and it signs as its
   * profile's default signer, if the profile has one.
   */
  static final Kind<Long, String> ACCESS_TOKEN =
      Kind.ofString("connection.access-token", Long.class)
          .contextLong("connection", Long::longValue);

  private final JdbcClient jdbc;
  private final Sealer<Long, String> sealer;
  private final Opener<Long, String> opener;
  private final Refresher<Long> refresher;

  ConnectionService(JdbcClient jdbc, Bulla bulla) {
    this.jdbc = jdbc;
    this.sealer = bulla.sealer(ACCESS_TOKEN);
    this.opener = bulla.opener(ACCESS_TOKEN);
    this.refresher = bulla.refresher(ACCESS_TOKEN);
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
    overwrite(id, sealer.seal(id, accessToken));
    return id;
  }

  /** Opens a connection's token; empty if there is no such connection. */
  public Optional<String> accessToken(long id) {
    return envelope(id).map(envelope -> opener.open(id, envelope).value());
  }

  /**
   * Opens connection {@code id}'s token as connection {@code otherId}'s: only the demo's "open as
   * another record" passes two different ids, to show that it fails.
   */
  Optional<Opened<String>> open(long id, long otherId) {
    return envelope(id).map(envelope -> opener.open(otherId, envelope));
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
      var opened = opener.open(row.id(), Envelope.fromText(row.accessToken()));
      return opened.staleness() instanceof Staleness.Stale ? "stale" : "current";
    } catch (RefusedException _) {
      return "unreadable";
    }
  }

  /**
   * Brings every stale token up to date: one refresh per row applies every fix this service can (a
   * rewrap onto new keys, a re-encrypt under a new cipher, a re-sign with the signer's new key) in
   * one write. Run it after a configuration change until it reports nothing updated and nothing
   * left; only then is an old key no longer needed.
   *
   * <p>A token that doesn't open is counted as refused and left alone, and the pass goes on. A key
   * service that can't be reached fails the pass, which is safe to run again.
   */
  public RefreshReport refreshStale() {
    var rows =
        jdbc.sql("select id, access_token from connection order by id").query(Row.class).list();
    var report = new RefreshReport.Tally();
    for (Row row : rows) {
      report.add(row.id(), refresh(row));
    }
    return report.report();
  }

  /**
   * Refreshes one row, and writes back what refreshing produced if the row still holds what was
   * read.
   */
  Swept refresh(Row row) {
    RefreshOutcome<Envelope> outcome;
    try {
      outcome = refresher.refresh(row.id(), Envelope.fromText(row.accessToken()));
    } catch (RejectedWriterException _) {
      return new Swept.Rejected();
    } catch (RefusedException _) {
      return new Swept.Refused();
    }
    boolean written =
        !(outcome instanceof RefreshOutcome.Replaced<Envelope>(var fresh, var _))
            || replace(row, fresh);
    return written ? new Swept.Done(outcome) : new Swept.ChangedMeanwhile();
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

  /** What a refresh pass did with one row. */
  sealed interface Swept {

    /** Refreshed; anything refreshing produced was written back. */
    record Done(RefreshOutcome<Envelope> outcome) implements Swept {}

    /** Replaced meanwhile: not written, so the next pass must look at it again. */
    record ChangedMeanwhile() implements Swept {}

    /** The token opens, but its writer is one this kind doesn't accept; a person decides. */
    record Rejected() implements Swept {}

    /** The token doesn't open: tampered with, or under a key this service can't use. */
    record Refused() implements Swept {}
  }
}
