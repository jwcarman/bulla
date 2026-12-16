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
import jakarta.persistence.IdClass;
import java.util.UUID;
import org.jwcarman.bulla.hibernate.Sealed;

/** A line with an {@code @IdClass}. */
@Entity
@IdClass(IdClassLine.Key.class)
public class IdClassLine {

  /** The id class. */
  public record Key(UUID orderId, int lineNo) {}

  @Id private UUID orderId;

  @Id private int lineNo;

  @Sealed("id-class-line.note")
  @Column(length = 1000)
  private String note;

  protected IdClassLine() {}

  public IdClassLine(UUID orderId, int lineNo, String note) {
    this.orderId = orderId;
    this.lineNo = lineNo;
    this.note = note;
  }

  public String note() {
    return note;
  }
}
