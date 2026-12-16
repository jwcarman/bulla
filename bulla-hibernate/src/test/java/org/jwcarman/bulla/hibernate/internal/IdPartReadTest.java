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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.error.ConfigurationException;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class IdPartReadTest {

  static final class Hidden {
    private final int part = 7;

    int part() {
      return part;
    }
  }

  @Test
  void a_private_part_is_read() throws NoSuchFieldException {
    var reader = MetamodelReader.reader(Hidden.class.getDeclaredField("part"));
    assertThat(reader.apply(new Hidden())).isEqualTo(7);
  }

  @Test
  void a_part_in_a_package_that_isnt_open_is_refused_naming_it() throws NoSuchFieldException {
    var field = String.class.getDeclaredField("value");
    assertThatThrownBy(() -> MetamodelReader.reader(field))
        .isInstanceOf(ConfigurationException.class)
        .hasMessageContaining("java.lang.String.value");
  }
}
