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

/**
 * The name a part of a composite id is bound under, kept when the Java field is renamed. Without
 * it, a part is bound under its field name, and renaming the field stops existing rows from
 * opening; the bindings-file check catches that and suggests this annotation.
 *
 * <pre>{@code
 * @Embeddable
 * record OrderLineId(@BindAs("lineNo") int line, UUID orderId) {}
 * }</pre>
 */
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.FIELD)
public @interface BindAs {

  /**
   * The bound name.
   *
   * @return the name
   */
  String value();
}
