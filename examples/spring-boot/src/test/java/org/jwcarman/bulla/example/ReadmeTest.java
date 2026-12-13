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
package org.jwcarman.bulla.example;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

/**
 * Keeps the README's commands in step with the files they name: every Compose command, in a code
 * block or inline in the prose, runs from the repository root against this module's compose.yaml
 * and names only services it defines, and every profile the README runs exists.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ReadmeTest {

  private static final String COMPOSE = "docker compose -f examples/spring-boot/compose.yaml";
  private static final Pattern CODE_BLOCK = Pattern.compile("```bash\\n(.*?)```", Pattern.DOTALL);
  private static final Pattern INLINE_CODE = Pattern.compile("(?<!`)`([^`\\n]+)`(?!`)");
  private static final Pattern SERVICES_SECTION =
      Pattern.compile("^services:\\n(.*?)(?=^\\S)", Pattern.DOTALL | Pattern.MULTILINE);
  private static final Pattern SERVICE = Pattern.compile("^ {2}([a-z0-9-]+):$", Pattern.MULTILINE);

  /** Compose named in prose without running anything: the version check and the wait command. */
  private static final Set<String> MENTIONS =
      Set.of("docker compose version", "docker compose wait");

  private static final Pattern NAMES_A_SERVICE =
      Pattern.compile(
          "docker compose \\S+ \\S+ (?:wait|stop|start|restart|logs|exec) ([a-z0-9-]+)");
  private static final Pattern PROFILES = Pattern.compile("-Dspring-boot\\.run\\.profiles=(\\S+)");

  private static List<String> commands;

  @BeforeAll
  static void readTheReadmesCommands() throws IOException {
    var readme = Files.readString(Path.of("README.md"), UTF_8);
    Matcher block = CODE_BLOCK.matcher(readme);
    commands = new ArrayList<>();
    while (block.find()) {
      commands.addAll(block.group(1).lines().toList());
    }
    Matcher inline = INLINE_CODE.matcher(CODE_BLOCK.matcher(readme).replaceAll(""));
    while (inline.find()) {
      commands.add(inline.group(1));
    }
  }

  private static List<String> matches(Pattern pattern, int group) {
    List<String> found = new ArrayList<>();
    for (String command : commands) {
      Matcher matcher = pattern.matcher(command);
      while (matcher.find()) {
        found.add(matcher.group(group));
      }
    }
    return found;
  }

  @Test
  void runs_every_compose_command_from_the_repository_root_against_this_compose_file() {
    var compose =
        commands.stream()
            .filter(line -> line.contains("docker compose"))
            .filter(line -> !MENTIONS.contains(line.strip()))
            .toList();

    assertThat(compose)
        .contains(COMPOSE + " logs openbao-init", COMPOSE + " stop openbao")
        .allSatisfy(line -> assertThat(line).contains(COMPOSE + " "));
  }

  @Test
  void names_only_services_that_compose_yaml_defines() throws IOException {
    Matcher section = SERVICES_SECTION.matcher(Files.readString(Path.of("compose.yaml"), UTF_8));
    assertThat(section.find()).as("a services: section").isTrue();
    Matcher service = SERVICE.matcher(section.group(1));
    List<String> services = new ArrayList<>();
    while (service.find()) {
      services.add(service.group(1));
    }

    assertThat(services).containsExactly("openbao", "keygen", "openbao-init");
    assertThat(matches(NAMES_A_SERVICE, 1))
        .contains("openbao-init", "openbao")
        .allSatisfy(name -> assertThat(services).contains(name));
  }

  @Test
  void runs_only_profiles_that_exist() {
    var profiles =
        matches(PROFILES, 1).stream().flatMap(list -> Set.of(list.split(",")).stream()).toList();

    assertThat(profiles)
        .contains("env", "rotated", "cipher", "openbao", "vault")
        .allSatisfy(profile ->
            assertThat(new ClassPathResource("application-" + profile + ".yml").exists())
                .as(profile)
                .isTrue());
  }
}
