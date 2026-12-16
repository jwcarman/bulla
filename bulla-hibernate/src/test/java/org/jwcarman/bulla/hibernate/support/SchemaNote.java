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

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import java.util.UUID;
import org.jwcarman.bulla.hibernate.Sealed;

/** A note in a schema-per-tenant (or database-per-tenant) setup: no tenant attribute. */
@Entity
public class SchemaNote {

  @Id private UUID id = UUID.randomUUID();

  @Sealed("schema-note.text")
  @Column(length = 1000)
  private String text;

  protected SchemaNote() {}

  public SchemaNote(String text) {
    this.text = text;
  }

  public UUID id() {
    return id;
  }

  public String text() {
    return text;
  }
}
