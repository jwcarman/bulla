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

import java.util.StringJoiner;
import org.hibernate.StatelessSession;
import org.hibernate.engine.spi.SharedSessionContractImplementor;
import org.hibernate.event.spi.PostInsertEvent;
import org.hibernate.event.spi.PostInsertEventListener;
import org.hibernate.event.spi.PostLoadEvent;
import org.hibernate.event.spi.PostLoadEventListener;
import org.hibernate.event.spi.PostUpdateEvent;
import org.hibernate.event.spi.PostUpdateEventListener;
import org.hibernate.event.spi.PreInsertEvent;
import org.hibernate.event.spi.PreInsertEventListener;
import org.hibernate.event.spi.PreUpdateEvent;
import org.hibernate.event.spi.PreUpdateEventListener;
import org.hibernate.persister.entity.EntityPersister;
import org.jwcarman.bulla.error.BullaException;
import org.jwcarman.bulla.hibernate.RowKey;
import org.jwcarman.bulla.hibernate.SealedFieldException;

/**
 * Tells the sealed field type which row Hibernate is writing, and opens sealed columns into the
 * entity and Hibernate's snapshot on load.
 */
final class SealingListener
    implements PreInsertEventListener,
        PostInsertEventListener,
        PreUpdateEventListener,
        PostUpdateEventListener,
        PostLoadEventListener {

  private final SealingRegistry registry;

  SealingListener(SealingRegistry registry) {
    this.registry = registry;
  }

  @Override
  public boolean onPreInsert(PreInsertEvent event) {
    if (registry.isAudit(event.getPersister())) {
      sealAudit(event);
    }
    begin(event.getPersister(), event.getId(), event.getEntity(), event.getSession());
    return false;
  }

  @Override
  public void onPostInsert(PostInsertEvent event) {
    RowWrite.end();
  }

  @Override
  public boolean onPreUpdate(PreUpdateEvent event) {
    begin(event.getPersister(), event.getId(), event.getEntity(), event.getSession());
    return false;
  }

  @Override
  public void onPostUpdate(PostUpdateEvent event) {
    RowWrite.end();
  }

  /**
   * Records the row about to be written. An entity's sealed fields are sealed as they're bound,
   * with the row's key; an audit row's were sealed already, so its envelopes are bound as they are.
   */
  private void begin(
      EntityPersister persister,
      Object id,
      Object entity,
      SharedSessionContractImplementor session) {
    if (!registry.writesSealedFields(persister)) {
      return;
    }
    refuseStateless(session);
    RowKey key =
        registry.isAudit(persister) ? null : registry.rowKey(persister, id, entity, session);
    RowWrite.begin(new RowWrite(session, registry, key, true));
  }

  /**
   * Seals an Envers audit row's sealed columns, each with its own field's purpose. Envers gives its
   * audit columns one shared copy of the sealed type, which can't tell them apart, so they're
   * sealed here, by name, rather than as they're bound.
   */
  private void sealAudit(PreInsertEvent event) {
    var persister = event.getPersister();
    var key = registry.rowKey(persister, event.getId(), event.getEntity(), event.getSession());
    var state = event.getState();
    for (var field : registry.sealedFields(persister)) {
      if (state[field.index()] instanceof String plaintext) {
        var envelope = registry.seal(field.purpose(), key, plaintext);
        state[field.index()] = envelope;
        persister.setValue(event.getEntity(), field.index(), envelope);
      }
    }
  }

  private static String idText(RowKey key) {
    var id = key.entries().get("id");
    if (id != null) {
      return id;
    }
    var parts = new StringJoiner(", ", "(", ")");
    // Every composite part's entry name starts with "id."; '/' sorts right after '.'.
    key.entries()
        .subMap("id.", "id/")
        .forEach((name, value) -> parts.add(name.substring("id.".length()) + "=" + value));
    return parts.toString();
  }

  private static void refuseStateless(SharedSessionContractImplementor session) {
    if (session instanceof StatelessSession) {
      throw new UnsupportedOperationException(
          "Entities with sealed fields can't be written through a StatelessSession: it never"
              + " opens sealed values on load; use a regular Session");
    }
  }

  @Override
  public void onPostLoad(PostLoadEvent event) {
    var persister = event.getPersister();
    if (!registry.hasSealedFields(persister)) {
      return;
    }
    var entity = event.getEntity();
    var key = registry.rowKey(persister, event.getId(), event.getEntity(), event.getSession());
    // Null for a read-only entity, which keeps no snapshot.
    var snapshot =
        event.getSession().getPersistenceContextInternal().getEntry(entity).getLoadedState();
    for (var field : registry.sealedFields(persister)) {
      if (persister.getValue(entity, field.index()) instanceof String envelope) {
        String plaintext;
        try {
          plaintext = registry.open(field.purpose(), key, envelope).value();
        } catch (BullaException e) {
          throw new SealedFieldException(persister.getEntityName(), field.name(), idText(key), e);
        }
        persister.setValue(entity, field.index(), plaintext);
        if (snapshot != null) {
          snapshot[field.index()] = plaintext;
        }
      }
    }
  }
}
