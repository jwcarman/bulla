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

import java.util.OptionalInt;

/**
 * What one batch of a refresh sweep did, counted per sealed value.
 *
 * @param current values already current, left alone
 * @param replaced stale values replaced with current ones
 * @param blocked stale values that couldn't be replaced yet (a key service is down, or the value
 *     must be re-endorsed); Bulla's stale listener hears why
 * @param skipped stale values changed by someone else since the batch read them, left alone
 * @param next the offset of the next batch, or empty when this was the last
 */
public record RefreshBatch(int current, int replaced, int blocked, int skipped, OptionalInt next) {}
