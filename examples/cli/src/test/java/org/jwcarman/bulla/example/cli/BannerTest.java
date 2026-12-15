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
package org.jwcarman.bulla.example.cli;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.KeyAlgs;

/** The banner the prompt starts with. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class BannerTest {

  @Test
  void shows_the_name_the_version_and_the_starting_setup() {
    String text = String.join("\n", Banner.lines(Paint.PLAIN, Setup.START, 0));

    assertThat(text)
        .contains(" |____/ \\__,_|_|_|\\__,_|")
        .contains(Banner.TAGLINE)
        .contains("version " + Cbom.VERSION)
        .containsPattern(
            "sealing +" + KeyAlgs.LOCAL_HKDF_SHA256 + " +cipher +" + Ciphers.AES_256_GCM)
        .containsPattern("signing +off +store +0 records")
        .doesNotContain("retired")
        .doesNotContain("\u001b[");
  }

  @Test
  void shows_the_signer_the_retired_algorithms_and_the_record_count() {
    var setup =
        new Setup(
            KeyAlgs.ML_KEM_768,
            Ciphers.AES_256_GCM,
            Optional.of("ML-DSA-65"),
            List.of("ML-DSA-65"),
            Map.of(KeyAlgs.LOCAL_HKDF_SHA256, Setup.Retirement.DECRYPT_ONLY));

    String text = String.join("\n", Banner.lines(Paint.PLAIN, setup, 1));

    assertThat(text)
        .containsPattern("sealing +" + KeyAlgs.ML_KEM_768)
        .containsPattern("(?m)signing +ML-DSA-65 +store +1 record$")
        .containsPattern("retired +" + KeyAlgs.LOCAL_HKDF_SHA256 + " \\(decrypt-only\\)");
  }

  @Test
  void is_coloured_on_a_terminal_that_understands_colour() {
    assertThat(String.join("\n", Banner.lines(Paint.COLOR, Setup.START, 0)))
        .contains("\u001b[1;38;5;173m");
  }
}
