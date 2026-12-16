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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.OptionalInt;
import org.hibernate.Session;
import org.hibernate.engine.spi.SharedSessionContractImplementor;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.error.BullaException;
import org.jwcarman.bulla.hibernate.RefreshBatch;
import org.jwcarman.bulla.refresh.RefreshOutcome;

/**
 * One batch of a refresh sweep: reads ids, tenants and envelopes with a projection (no entities, no
 * post-load), refreshes each value, and writes a replacement only if the column still holds the
 * envelope that was read.
 */
final class RefreshSweep {

  private RefreshSweep() {}

  static RefreshBatch refresh(
      SealingRegistry registry, EntityManager em, Class<?> entity, int offset, int limit) {
    var plan = registry.plan(entity);
    var session = em.unwrap(Session.class);
    var sealed = plan.binding().sealed();
    var select = new StringBuilder("select id(e)");
    if (plan.tenantAttribute() != null) {
      select.append(", e.").append(plan.tenantAttribute());
    }
    sealed.forEach(attribute -> select.append(", e.").append(attribute.attribute()));
    select.append(" from ").append(plan.entityName()).append(" e order by id(e)");
    var rows =
        session
            .createSelectionQuery(select.toString(), Object[].class)
            .setFirstResult(offset)
            .setMaxResults(limit)
            .getResultList();
    var sessionTenant =
        session.unwrap(SharedSessionContractImplementor.class).getTenantIdentifierValue();
    int current = 0;
    int replaced = 0;
    int blocked = 0;
    int skipped = 0;
    var refused = new LinkedHashSet<Object>();
    var first = plan.tenantAttribute() != null ? 2 : 1;
    for (var row : rows) {
      var id = row[0];
      var tenant = plan.tenantAttribute() != null ? row[1] : sessionTenant;
      var key = plan.rowKey(id, tenant);
      for (int i = 0; i < sealed.size(); i++) {
        if (!(row[first + i] instanceof String envelope)) {
          continue;
        }
        var purpose = sealed.get(i).purpose();
        RefreshOutcome<Envelope> outcome;
        try {
          outcome = registry.refresh(purpose, key, Envelope.fromText(envelope));
        } catch (BullaException e) {
          // Moved, tampered with, or sealed under a key this Bulla doesn't hold: list the row and
          // go on, so one bad row can't stop a key from being retired.
          refused.add(id);
          continue;
        }
        switch (outcome) {
          case RefreshOutcome.Current<Envelope> c -> current++;
          case RefreshOutcome.Blocked<Envelope> b -> blocked++;
          case RefreshOutcome.Replaced<Envelope> r -> {
            var field = sealed.get(i).attribute();
            var swapped =
                swap(session, plan.entityName(), field, id, envelope, r.replacement().text());
            // One row or none: a value someone changed since it was read is skipped.
            replaced += swapped;
            skipped += 1 - swapped;
          }
        }
      }
    }
    var next = rows.size() == limit ? OptionalInt.of(offset + limit) : OptionalInt.empty();
    return new RefreshBatch(current, replaced, blocked, skipped, List.copyOf(refused), next);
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
