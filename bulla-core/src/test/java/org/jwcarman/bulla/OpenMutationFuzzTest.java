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

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import com.code_intelligence.jazzer.junit.FuzzTest;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Timeout;

/**
 * Fuzzes edits of a fixed signed envelope (the committed two-slot vector, attached, streamed and as
 * text, and a signed detached vector's header and body): any edit must fail with the generic
 * exception, and edits that cancel out must open to the original plaintext. In the normal build
 * Jazzer replays the committed inputs (regression mode); with {@code JAZZER_FUZZ=1} (the {@code
 * fuzz} profile) it fuzzes for real.
 *
 * <p>Kept apart from {@link HeaderDecodeFuzzTest} because jazzer-junit fuzzes only the first
 * {@code @FuzzTest} it finds per JVM; the {@code fuzz} profile forks a JVM per class.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class OpenMutationFuzzTest {

  @Timeout(10)
  @FuzzTest(maxDuration = "120s")
  void mutated_valid_envelope_never_opens(FuzzedDataProvider data) {
    FuzzChecks.openMutatedEnvelope(data);
  }
}
