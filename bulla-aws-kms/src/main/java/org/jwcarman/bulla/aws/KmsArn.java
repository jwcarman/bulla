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
package org.jwcarman.bulla.aws;

import java.util.Optional;
import java.util.regex.Pattern;

/**
 * A parsed KMS key or alias ARN.
 *
 * @param arn the whole ARN
 * @param partition the partition, such as {@code aws} or {@code aws-cn}
 * @param region the Region
 * @param account the 12-digit account id
 * @param resource the key id, or the alias name
 * @param isKey whether it names a key (else an alias)
 */
record KmsArn(
    String arn, String partition, String region, String account, String resource, boolean isKey) {

  private static final String MULTI_REGION_PREFIX = "mrk-";

  private static final Pattern PATTERN =
      Pattern.compile(
          "arn:(aws[a-z-]*):kms:([a-z]{2}(?:-[a-z]++)++-\\d+):(\\d{12}):"
              + "(?:(key)/([a-z0-9-]+)|alias/([A-Za-z0-9/_-]+))");

  static Optional<KmsArn> parse(String arn) {
    var matcher = PATTERN.matcher(arn);
    if (!matcher.matches()) {
      return Optional.empty();
    }
    var isKey = matcher.group(4) != null;
    return Optional.of(
        new KmsArn(
            arn,
            matcher.group(1),
            matcher.group(2),
            matcher.group(3),
            matcher.group(isKey ? 5 : 6),
            isKey));
  }

  /** The Region and the key id or alias name: no partition and no account. */
  String where() {
    return "region " + region + ", " + (isKey ? "key " : "alias ") + resource;
  }

  boolean sameAccount(KmsArn other) {
    return partition.equals(other.partition) && account.equals(other.account);
  }

  boolean sameKey(KmsArn other) {
    return resource.equals(other.resource)
        && (region.equals(other.region) || resource.startsWith(MULTI_REGION_PREFIX));
  }
}
