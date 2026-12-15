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
/**
 * A test kit for code that uses Bulla. Add {@code bulla-test} at test scope only, never to
 * production code: its keys are random and lost when the test ends.
 *
 * <p>{@link TestBulla} builds a {@code Bulla} with no configuration, optionally with a signer, and
 * seals stale values for refresh sweeps; {@link RecordingStaleListener} remembers the stale reads
 * and refresh leftovers it hears.
 */
package org.jwcarman.bulla.test;
