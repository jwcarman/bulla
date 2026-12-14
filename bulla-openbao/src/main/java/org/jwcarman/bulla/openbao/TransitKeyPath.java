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
package org.jwcarman.bulla.openbao;

import java.util.Optional;
import java.util.regex.Pattern;
import org.jwcarman.bulla.BullaConfigurationException;

/**
 * A Transit key's path, {@code <mount>/keys/<name>}, such as {@code transit/keys/orders} or {@code
 * team/transit/keys/orders}: the mount is one or more segments and the name one, each of {@code
 * [A-Za-z0-9._-]} not starting with a dot, so never empty, {@code .} or {@code ..}, and never
 * holding {@code ?}, {@code #} or {@code %}.
 *
 * @param mount the Transit mount path
 * @param name the Transit key name
 */
record TransitKeyPath(String mount, String name) {

  /** A path segment: no slashes, and no leading dot, so never {@code .} or {@code ..}. */
  private static final String SEGMENT = "[A-Za-z0-9_-][A-Za-z0-9._-]*+";

  /**
   * Segments joined by single slashes. The quantifiers are possessive: a segment never contains a
   * slash, so giving characters back can never help a match, and a possessive group repeats without
   * recursing, so a very long path cannot overflow the stack.
   */
  private static final Pattern MOUNT_PATTERN = Pattern.compile(SEGMENT + "(?:/" + SEGMENT + ")*+");

  private static final Pattern NAME_PATTERN = Pattern.compile(SEGMENT);
  private static final String KEYS = "/keys/";

  /**
   * Reads a path. The name is the last segment, so a mount may itself end in {@code keys}.
   *
   * @param path the text
   * @return the path, or empty if {@code path} is not {@code <mount>/keys/<name>}
   */
  static Optional<TransitKeyPath> parse(String path) {
    var keys = path.lastIndexOf(KEYS);
    if (keys < 0) {
      return Optional.empty();
    }
    var mount = path.substring(0, keys);
    var name = path.substring(keys + KEYS.length());
    return MOUNT_PATTERN.matcher(mount).matches() && NAME_PATTERN.matcher(name).matches()
        ? Optional.of(new TransitKeyPath(mount, name))
        : Optional.empty();
  }

  /**
   * Reads a key's {@code key} setting.
   *
   * @param path the setting's value
   * @return the path
   * @throws BullaConfigurationException if it is not {@code <mount>/keys/<name>}, never with its
   *     value
   */
  static TransitKeyPath setting(String path) {
    return parse(path)
        .orElseThrow(() ->
            new BullaConfigurationException(
                "key must be <mount>/keys/<name>, such as transit/keys/orders ([A-Za-z0-9._-]"
                    + " segments, none starting with a dot)"));
  }
}
