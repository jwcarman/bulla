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
package org.jwcarman.bulla.hibernate.binding;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Compares the current layout with the one committed in a bindings file. Values sealed under one
 * binding don't open under another, so a renamed key part, a renamed purpose or a changed key type
 * would make existing rows unreadable; this check catches that in a test, before it ships.
 */
public final class BindingsFile {

  private static final String SEPARATOR = "  ";

  private static final Pattern SPLIT = Pattern.compile(" {2}");

  private BindingsFile() {}

  /**
   * Fails unless the file records exactly the current layout. A missing file is written; new
   * purposes are added to it; either way the check fails until the file is committed. A changed or
   * removed binding is never written: the message says how to keep existing rows readable.
   *
   * @param layout the current layout, from {@link Layout#of}
   * @param file the bindings file
   * @throws AssertionError if the file is missing or differs
   */
  public static void assertUnchanged(String layout, Path file) {
    if (!Files.exists(file)) {
      write(file, layout);
      throw new AssertionError(
          "bulla-hibernate wrote "
              + file
              + " with the current sealed bindings; commit it. From now on this check fails if a"
              + " binding changes in a way that would make existing rows unreadable.");
    }
    var before = lines(read(file));
    var after = lines(layout);
    if (before.equals(after)) {
      return;
    }
    var problems = new ArrayList<String>();
    for (var entry : before.entrySet()) {
      var purpose = entry.getKey();
      var now = after.get(purpose);
      if (now == null) {
        problems.add(missing(purpose, entry.getValue(), before, after));
      } else if (!now.equals(entry.getValue())) {
        problems.add(changed(entry.getValue(), now));
      }
    }
    if (problems.isEmpty()) {
      write(file, layout);
      var added = new StringBuilder();
      after.forEach((purpose, line) -> {
        if (!before.containsKey(purpose)) {
          added.append("\n  ").append(line);
        }
      });
      throw new AssertionError(
          "bulla-hibernate added new sealed bindings to " + file + "; commit it:" + added);
    }
    throw new AssertionError(
        "Sealed bindings changed since "
            + file
            + " was committed; existing rows would no longer open.\n"
            + String.join("\n", problems));
  }

  private static String missing(
      String purpose, String line, Map<String, String> before, Map<String, String> after) {
    var key = key(line);
    for (var entry : after.entrySet()) {
      if (!before.containsKey(entry.getKey()) && key(entry.getValue()).equals(key)) {
        return "- The purpose '"
            + purpose
            + "' is now '"
            + entry.getKey()
            + "'. Rows sealed under the old purpose won't open: change it back to '"
            + purpose
            + "'.";
      }
    }
    return "- The purpose '"
        + purpose
        + "' is no longer sealed by any entity. If you removed it on purpose (and migrated or"
        + " dropped its rows), delete its line from the file:\n  "
        + line;
  }

  private static String changed(String recorded, String current) {
    var before = parts(recorded);
    var after = parts(current);
    var renames = renames(before, after);
    if (!renames.isEmpty()) {
      return "- A part of the key was renamed. Put "
          + String.join(" and ", renames)
          + " to keep existing rows readable.\n  recorded: "
          + recorded
          + "\n  current:  "
          + current;
    }
    var what = before.contains("tenant") == after.contains("tenant") ? "key" : "tenant binding";
    return "- The "
        + what
        + " of '"
        + purpose(recorded)
        + "' changed, so its rows won't open. Change it back, or migrate: seal the values into a"
        + " new field with a new purpose (see the docs on adopting sealing).\n  recorded: "
        + recorded
        + "\n  current:  "
        + current;
  }

  private static List<String> renames(List<String> before, List<String> after) {
    var gone = new ArrayList<>(before);
    gone.removeAll(after);
    var come = new ArrayList<>(after);
    come.removeAll(before);
    var renames = new ArrayList<String>();
    if (gone.size() != come.size()) {
      return renames;
    }
    for (var old : gone) {
      var match =
          come.stream()
              .filter(part -> part.startsWith("id.") && type(part).equals(type(old)))
              .findFirst();
      if (match.isEmpty() || !old.startsWith("id.")) {
        return List.of();
      }
      come.remove(match.get());
      renames.add(
          "@BindAs(\"" + name(old) + "\") on the id part now named '" + name(match.get()) + "'");
    }
    return renames;
  }

  private static String name(String part) {
    return part.substring("id.".length(), part.indexOf(':'));
  }

  private static String type(String part) {
    return part.substring(part.indexOf(':') + 1);
  }

  private static String purpose(String line) {
    return SPLIT.split(line)[0];
  }

  private static List<String> parts(String line) {
    var fields = Arrays.asList(SPLIT.split(line));
    return fields.subList(1, fields.size());
  }

  private static String key(String line) {
    return String.join(SEPARATOR, parts(line));
  }

  private static Map<String, String> lines(String layout) {
    var lines = new LinkedHashMap<String, String>();
    layout
        .lines()
        .map(String::strip)
        .filter(line -> !line.isEmpty())
        .forEach(line -> lines.put(purpose(line), line));
    return lines;
  }

  private static String read(Path file) {
    try {
      return Files.readString(file);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private static void write(Path file, String layout) {
    try {
      var parent = file.toAbsolutePath().getParent();
      Files.createDirectories(Objects.requireNonNull(parent));
      Files.writeString(file, layout);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }
}
