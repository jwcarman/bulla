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
package org.jwcarman.bulla;

import com.code_intelligence.jazzer.junit.FuzzTest;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Timeout;

/**
 * Fuzzes the other public methods that parse untrusted envelopes: the detached and streaming opens,
 * rewrap, rewrapHeader, recontext, reencrypt, resign, attest and migrate. In the normal build
 * Jazzer replays the committed inputs (regression mode); with {@code JAZZER_FUZZ=1} (the {@code
 * fuzz} profile) it fuzzes for real. Each input reaches every entry point, so the longer {@code
 * maxDuration} gives each of them about a minute.
 *
 * <p>Kept in its own class because jazzer-junit fuzzes only the first {@code @FuzzTest} it finds
 * per JVM; the {@code fuzz} profile forks a JVM per class.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class EntryPointFuzzTest {

  @Timeout(10)
  @FuzzTest(maxDuration = "600s")
  void every_entry_point_only_throws_envelope_open_exception(byte[] data) {
    FuzzChecks.reachEveryEntryPoint(data);
  }
}
