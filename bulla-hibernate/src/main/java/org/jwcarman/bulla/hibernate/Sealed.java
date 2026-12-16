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

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import org.hibernate.annotations.Type;
import org.jwcarman.bulla.hibernate.internal.SealedStringType;

/**
 * Seals an entity's {@code String} field: the entity holds plaintext, the column holds an envelope
 * bound to the row's id and, when there is one, its tenant.
 *
 * <pre>{@code
 * @Sealed("customer.ssn")
 * @Column(length = 1000)
 * private String ssn;
 * }</pre>
 */
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.FIELD)
@Type(SealedStringType.class)
public @interface Sealed {

  /**
   * The purpose: names the kind of value, globally. Never change it once rows are sealed: rows
   * sealed under one purpose don't open under another. {@code <entity>.<field>} is a good shape.
   *
   * @return the purpose
   */
  String value();

  /**
   * The identities allowed to write this field, as {@code Kind.writtenBy} takes them. Empty (the
   * default): sealed as the Bulla's default signer, if it has one.
   *
   * @return the writer identities
   */
  String[] writtenBy() default {};
}
