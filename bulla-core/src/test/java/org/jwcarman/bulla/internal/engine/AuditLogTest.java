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
package org.jwcarman.bulla.internal.engine;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.ResourceBundle;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class AuditLogTest {

  private final Recording logger = new Recording();
  private final AuditLog audit = new AuditLog(logger);

  @Nested
  class The_label {

    @Test
    void has_its_quotes_and_backslashes_escaped() {
      audit.endorsed("say\"hi\\", "sid", "unsigned", new byte[] {1}, new byte[] {2}, "reason");

      assertThat(logger.lines)
          .singleElement()
          .asString()
          .startsWith("endorse kind=\"say\\\"hi\\\\\" ");
    }

    @Test
    void has_every_unprintable_character_escaped_so_the_record_stays_one_line() {
      audit.endorsed(
          "a\nb\u2028c\u200bd", "sid", "unsigned", new byte[] {1}, new byte[] {2}, "reason");

      assertThat(logger.lines)
          .singleElement()
          .asString()
          .startsWith("endorse kind=\"a\\u000ab\\u2028c\\u200bd\" sid=sid ")
          .doesNotContain("\n", "\u2028", "\u200b");
    }
  }

  /** A logger that records each message. */
  private static final class Recording implements System.Logger {

    private final List<String> lines = new CopyOnWriteArrayList<>();

    @Override
    public String getName() {
      return "recording";
    }

    @Override
    public boolean isLoggable(Level level) {
      return true;
    }

    @Override
    public void log(Level level, ResourceBundle bundle, String msg, Throwable thrown) {
      lines.add(msg);
    }

    @Override
    public void log(Level level, ResourceBundle bundle, String format, Object... params) {
      lines.add(format);
    }
  }
}
