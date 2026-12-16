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
package org.jwcarman.bulla.hibernate.support;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.hibernate.event.spi.PostDeleteEvent;
import org.hibernate.event.spi.PostDeleteEventListener;
import org.hibernate.event.spi.PostInsertEvent;
import org.hibernate.event.spi.PostInsertEventListener;
import org.hibernate.event.spi.PostUpdateEvent;
import org.hibernate.event.spi.PostUpdateEventListener;
import org.hibernate.persister.entity.EntityPersister;

/** Stands in for Envers or an audit listener: records every state value later listeners get. */
public final class Snooper
    implements PostInsertEventListener, PostUpdateEventListener, PostDeleteEventListener {

  private final List<Object> seen = Collections.synchronizedList(new ArrayList<>());

  public List<Object> seen() {
    return List.copyOf(seen);
  }

  @Override
  public void onPostInsert(PostInsertEvent event) {
    seen.addAll(Arrays.asList(event.getState()));
  }

  @Override
  public void onPostUpdate(PostUpdateEvent event) {
    seen.addAll(Arrays.asList(event.getState()));
    if (event.getOldState() != null) {
      seen.addAll(Arrays.asList(event.getOldState()));
    }
  }

  @Override
  public void onPostDelete(PostDeleteEvent event) {
    if (event.getDeletedState() != null) {
      seen.addAll(Arrays.asList(event.getDeletedState()));
    }
  }

  @Override
  public boolean requiresPostCommitHandling(EntityPersister persister) {
    return false;
  }
}
