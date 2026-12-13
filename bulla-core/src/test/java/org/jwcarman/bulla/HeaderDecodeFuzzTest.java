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
 * Fuzzes every entry point that parses untrusted envelope bytes. In the normal build Jazzer replays
 * the committed inputs (regression mode); with {@code JAZZER_FUZZ=1} (the {@code fuzz} profile) it
 * fuzzes for real. {@code @Timeout} becomes libFuzzer's per-input {@code -timeout}, so a hang is a
 * finding.
 *
 * <p>Kept apart from {@link OpenMutationFuzzTest} because jazzer-junit fuzzes only the first
 * {@code @FuzzTest} it finds per JVM; the {@code fuzz} profile forks a JVM per class.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class HeaderDecodeFuzzTest {

  @Timeout(10)
  @FuzzTest(maxDuration = "120s")
  void header_decode_only_throws_envelope_open_exception(byte[] data) {
    FuzzChecks.decodeArbitraryBytes(data);
  }
}
