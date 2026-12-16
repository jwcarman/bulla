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

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * What one batch of a refresh sweep did, counted per sealed value.
 *
 * @param current values already current, left alone
 * @param replaced stale values replaced with current ones
 * @param blocked stale values that couldn't be replaced yet (a key service is down, or the value
 *     must be re-endorsed); Bulla's stale listener hears why
 * @param skipped stale values changed by someone else since the batch read them, left alone
 * @param refused the ids of rows with a value that couldn't be opened (moved from another row or
 *     tenant, tampered with, or sealed under a key this Bulla doesn't hold), left alone; loading
 *     one fails with a {@link SealedFieldException}
 * @param after the id of the last row this batch read, to pass to the next batch; empty when this
 *     was the last batch
 */
public record RefreshBatch(
    int current,
    int replaced,
    int blocked,
    int skipped,
    List<Object> refused,
    Optional<Object> after) {

  /**
   * Creates a batch's result.
   *
   * @throws NullPointerException if {@code refused} or {@code after} is null
   */
  public RefreshBatch {
    refused = List.copyOf(refused);
    Objects.requireNonNull(after, "after");
  }
}
