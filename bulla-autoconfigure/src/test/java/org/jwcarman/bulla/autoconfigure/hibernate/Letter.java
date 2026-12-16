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
package org.jwcarman.bulla.autoconfigure.hibernate;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import java.util.UUID;
import org.jwcarman.bulla.hibernate.Sealed;

/** A second entity, with two sealed fields, so three sealed fields share one user type class. */
@Entity
public class Letter {

  @Id private UUID id = UUID.randomUUID();

  @Sealed("letter.subject")
  @Column(length = 1000)
  private String subject;

  @Sealed("letter.body")
  @Column(length = 1000)
  private String body;

  protected Letter() {}

  public Letter(String subject, String body) {
    this.subject = subject;
    this.body = body;
  }

  public UUID id() {
    return id;
  }

  public String subject() {
    return subject;
  }

  public String body() {
    return body;
  }
}
