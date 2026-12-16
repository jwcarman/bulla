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
package org.jwcarman.bulla.hibernate.internal;

import jakarta.persistence.EntityManager;
import java.util.EnumMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.hibernate.Session;
import org.hibernate.engine.spi.SharedSessionContractImplementor;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.error.BullaException;
import org.jwcarman.bulla.hibernate.RefreshBatch;
import org.jwcarman.bulla.hibernate.RowKey;
import org.jwcarman.bulla.hibernate.binding.SealedAttribute;
import org.jwcarman.bulla.refresh.RefreshOutcome;

/**
 * One batch of a refresh sweep: reads ids, tenants and envelopes with a projection (no entities, no
 * post-load), refreshes each value, and writes a replacement only if the column still holds the
 * envelope that was read.
 */
final class RefreshSweep {

  private RefreshSweep() {}

  static RefreshBatch refresh(
      SealingRegistry registry, EntityManager em, Class<?> entity, Object after, int limit) {
    var plan = registry.plan(entity);
    var session = em.unwrap(Session.class);
    var sealed = plan.binding().sealed();
    var select = new StringBuilder("select id(e)");
    if (plan.tenantAttribute() != null) {
      select.append(", e.").append(plan.tenantAttribute());
    }
    sealed.forEach(attribute -> select.append(", e.").append(attribute.attribute()));
    select.append(" from ").append(plan.entityName()).append(" e");
    if (after != null) {
      select.append(" where id(e) > :after");
    }
    select.append(" order by id(e)");
    var query = session.createSelectionQuery(select.toString(), Object[].class);
    if (after != null) {
      query.setParameter("after", after);
    }
    var rows = query.setMaxResults(limit).getResultList();
    var sessionTenant =
        session.unwrap(SharedSessionContractImplementor.class).getTenantIdentifierValue();
    var tally = new Tally();
    var first = plan.tenantAttribute() != null ? 2 : 1;
    for (var row : rows) {
      var id = row[0];
      var key = plan.rowKey(id, plan.tenantAttribute() != null ? row[1] : sessionTenant);
      for (int i = 0; i < sealed.size(); i++) {
        if (row[first + i] instanceof String envelope) {
          tally.add(id, refresh(registry, session, plan, sealed.get(i), id, key, envelope));
        }
      }
    }
    var last = rows.size() == limit ? Optional.of(rows.getLast()[0]) : Optional.empty();
    return tally.batch(last);
  }

  /** What happened to one sealed value. */
  private enum Result {
    CURRENT,
    REPLACED,
    BLOCKED,
    SKIPPED,
    REFUSED
  }

  /**
   * A swap updates one row or none, and indexes this: none means someone changed the value since it
   * was read, so it is skipped.
   */
  private static final Result[] BY_ROWS_SWAPPED = {Result.SKIPPED, Result.REPLACED};

  private static Result refresh(
      SealingRegistry registry,
      Session session,
      EntityPlan plan,
      SealedAttribute attribute,
      Object id,
      RowKey key,
      String envelope) {
    RefreshOutcome<Envelope> outcome;
    try {
      outcome = registry.refresh(attribute.purpose(), key, Envelope.fromText(envelope));
    } catch (BullaException _) {
      // Moved, tampered with, or sealed under a key this Bulla doesn't hold: list the row and go
      // on, so one bad row can't stop a key from being retired.
      return Result.REFUSED;
    }
    return switch (outcome) {
      case RefreshOutcome.Current<Envelope> _ -> Result.CURRENT;
      case RefreshOutcome.Blocked<Envelope> _ -> Result.BLOCKED;
      case RefreshOutcome.Replaced<Envelope> r ->
          BY_ROWS_SWAPPED[
              swap(
                  session,
                  plan.entityName(),
                  attribute.attribute(),
                  id,
                  envelope,
                  r.replacement().text())];
    };
  }

  /** Counts a batch's results. */
  private static final class Tally {
    private final Map<Result, Integer> counts = new EnumMap<>(Result.class);
    private final Set<Object> refused = new LinkedHashSet<>();

    void add(Object id, Result result) {
      counts.merge(result, 1, Integer::sum);
      if (result == Result.REFUSED) {
        refused.add(id);
      }
    }

    RefreshBatch batch(Optional<Object> after) {
      return new RefreshBatch(
          count(Result.CURRENT),
          count(Result.REPLACED),
          count(Result.BLOCKED),
          count(Result.SKIPPED),
          List.copyOf(refused),
          after);
    }

    private int count(Result result) {
      return counts.getOrDefault(result, 0);
    }
  }

  /**
   * Replaces one column's envelope if it still holds the one that was read. The values are bound as
   * they are: they are envelopes already.
   */
  static int swap(
      Session session, String entity, String field, Object id, String old, String fresh) {
    RowWrite.begin(
        new RowWrite(session.unwrap(SharedSessionContractImplementor.class), null, null, false));
    try {
      return swapEnvelopes(session, entity, field, id, old, fresh);
    } finally {
      RowWrite.end();
    }
  }

  private static int swapEnvelopes(
      Session session, String entity, String field, Object id, String old, String fresh) {
    return session
        .createMutationQuery(
            "update "
                + entity
                + " e set e."
                + field
                + " = :fresh where id(e) = :id and e."
                + field
                + " = :old")
        .setParameter("fresh", fresh)
        .setParameter("id", id)
        .setParameter("old", old)
        .executeUpdate();
  }
}
