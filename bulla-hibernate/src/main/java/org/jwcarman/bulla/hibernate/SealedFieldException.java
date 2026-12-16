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
package org.jwcarman.bulla.hibernate;

import java.io.Serial;

/**
 * A sealed field's column couldn't be opened while loading its row: the value was moved from
 * another row or tenant, tampered with, or sealed under a key this Bulla doesn't hold. The cause is
 * Bulla's exception. The message names the entity, field and row, never the value.
 */
public final class SealedFieldException extends RuntimeException {

  @Serial private static final long serialVersionUID = 1L;

  private final String entity;
  private final String field;
  private final String id;

  /**
   * Creates the exception.
   *
   * @param entity the entity's name
   * @param field the sealed field's name
   * @param id the row's id, as text
   * @param cause Bulla's exception
   */
  public SealedFieldException(String entity, String field, String id, Throwable cause) {
    super(entity + "." + field + " of row " + id + " could not be opened", cause);
    this.entity = entity;
    this.field = field;
    this.id = id;
  }

  /**
   * The entity's name.
   *
   * @return the name
   */
  public String entity() {
    return entity;
  }

  /**
   * The sealed field's name.
   *
   * @return the name
   */
  public String field() {
    return field;
  }

  /**
   * The row's id, as text.
   *
   * @return the id
   */
  public String id() {
    return id;
  }
}
