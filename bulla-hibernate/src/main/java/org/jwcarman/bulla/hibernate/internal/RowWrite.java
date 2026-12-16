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

import org.hibernate.engine.spi.SharedSessionContractImplementor;
import org.jwcarman.bulla.hibernate.RowKey;

/**
 * The row Hibernate is writing on this thread, recorded by the pre-insert/pre-update hook and
 * cleared by the post hook. Hibernate binds a row's values between the two, so the sealed field
 * type seals with this row's key. A value bound with no row being written is a query parameter or a
 * bulk update, and is refused.
 *
 * <p>A row recorded by a hook counts only while its session is flushing: if another listener vetoes
 * the write, or the write fails, the post hook never runs, and a query run later in that session
 * must still be refused. Such a stale row is dropped when it's next looked up.
 *
 * <p>Envers' audit rows and the refresh sweep write envelopes they already hold: they record a
 * write with no key, and the type then binds envelopes as they are.
 *
 * @param session the session writing the row
 * @param registry the registry whose kinds seal it
 * @param key the row's key, or null when the values bound are envelopes already
 * @param duringFlush whether the write counts only while the session is flushing
 */
record RowWrite(
    SharedSessionContractImplementor session,
    SealingRegistry registry,
    RowKey key,
    boolean duringFlush) {

  private static final ThreadLocal<RowWrite> CURRENT = new ThreadLocal<>();

  static void begin(RowWrite write) {
    CURRENT.set(write);
  }

  static void end() {
    CURRENT.remove();
  }

  /**
   * The row being written in a session on this thread.
   *
   * @param session the session binding a value
   * @return the row, or null when that session isn't writing a row on this thread
   */
  static RowWrite current(SharedSessionContractImplementor session) {
    var write = CURRENT.get();
    if (write == null || write.session() != session) {
      return null;
    }
    if (write.duringFlush() && !session.getPersistenceContextInternal().isFlushing()) {
      CURRENT.remove();
      return null;
    }
    return write;
  }
}
