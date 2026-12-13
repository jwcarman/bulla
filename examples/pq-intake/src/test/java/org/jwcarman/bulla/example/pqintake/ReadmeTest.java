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
package org.jwcarman.bulla.example.pqintake;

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
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

/**
 * Keeps the README's commands in step with the files they name: the Compose file and its services,
 * the Maven profiles, the tokens openbao-init.sh creates, the ports and the store the applications
 * use, and the images the tests and the Spring Boot example run.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ReadmeTest {

  private static final String COMPOSE = "docker compose -f examples/pq-intake/compose.yaml";
  private static final String MAVEN = "./mvnw -pl examples/pq-intake spring-boot:run";
  private static final String INTAKE_YML = "intake.yml";
  private static final String READER_YML = "reader.yml";
  private static final Pattern CODE_BLOCK = Pattern.compile("```bash\\n(.*?)```", Pattern.DOTALL);
  private static final Pattern INLINE_CODE = Pattern.compile("(?<!`)`([^`\\n]+)`(?!`)");
  private static final Pattern SERVICES_SECTION =
      Pattern.compile("^services:\\n(.*?)(?=^\\S)", Pattern.DOTALL | Pattern.MULTILINE);
  private static final Pattern SERVICE = Pattern.compile("^ {2}([a-z0-9-]+):$", Pattern.MULTILINE);
  private static final Pattern IMAGE = Pattern.compile("^ +image: (\\S+)$", Pattern.MULTILINE);
  private static final Pattern PORT = Pattern.compile("^ {2}port: (\\d+)$", Pattern.MULTILINE);
  private static final Pattern STORE = Pattern.compile("^ {2}store: (\\S+)", Pattern.MULTILINE);

  /** Compose named in prose without running anything: the version check and the wait command. */
  private static final Set<String> MENTIONS =
      Set.of("docker compose version", "docker compose wait");

  private static final Pattern NAMES_A_SERVICE =
      Pattern.compile("docker compose \\S+ \\S+ (?:wait|logs|exec(?: -e \\S+)?) ([a-z0-9-]+)");
  private static final Pattern MAVEN_PROFILE = Pattern.compile(" -P(\\S+)");

  private static String readme;
  private static List<String> commands;

  @BeforeAll
  static void readTheReadmesCommands() throws IOException {
    readme = Files.readString(Path.of("README.md"), UTF_8);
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

  private static List<String> matches(Pattern pattern, String text) {
    List<String> found = new ArrayList<>();
    Matcher matcher = pattern.matcher(text);
    while (matcher.find()) {
      found.add(matcher.group(1));
    }
    return found;
  }

  private static List<String> inCommands(Pattern pattern) {
    return commands.stream().flatMap(command -> matches(pattern, command).stream()).toList();
  }

  private static String resource(String name) throws IOException {
    return new ClassPathResource(name).getContentAsString(UTF_8);
  }

  private static String port(String config) throws IOException {
    return matches(PORT, resource(config)).getFirst();
  }

  @Nested
  class Compose {

    @Test
    void runs_every_compose_command_from_the_repository_root_against_this_compose_file() {
      var compose =
          commands.stream()
              .filter(line -> line.contains("docker compose"))
              .filter(line -> !MENTIONS.contains(line.strip()))
              .toList();

      assertThat(compose)
          .contains(COMPOSE + " up -d", COMPOSE + " down -v", COMPOSE + " logs openbao-init")
          .allSatisfy(line -> assertThat(line).startsWith(COMPOSE + " "));
    }

    @Test
    void names_only_services_that_compose_yaml_defines() throws IOException {
      Matcher section = SERVICES_SECTION.matcher(Files.readString(Path.of("compose.yaml"), UTF_8));
      assertThat(section.find()).as("a services: section").isTrue();
      var services = matches(SERVICE, section.group(1));

      assertThat(services).containsExactly("openbao", "keygen", "openbao-init");
      assertThat(inCommands(NAMES_A_SERVICE))
          .contains("openbao-init", "openbao")
          .allSatisfy(name -> assertThat(services).contains(name));
    }

    @Test
    void runs_the_images_the_tests_and_the_spring_boot_example_run() throws IOException {
      var images = matches(IMAGE, Files.readString(Path.of("compose.yaml"), UTF_8));
      var springBoot =
          matches(IMAGE, Files.readString(Path.of("../spring-boot/compose.yaml"), UTF_8));

      assertThat(images).hasSize(3).contains(OpenBaoContainer.IMAGE);
      assertThat(springBoot).containsAll(images);
    }
  }

  @Nested
  class Applications {

    @Test
    void runs_only_maven_profiles_that_exist() throws IOException {
      var pom = Files.readString(Path.of("pom.xml"), UTF_8);

      assertThat(inCommands(MAVEN_PROFILE))
          .containsExactlyInAnyOrder("intake", "reader")
          .allSatisfy(profile -> assertThat(pom).contains("<id>" + profile + "</id>"));
    }

    @Test
    void starts_each_application_with_its_own_token() {
      assertThat(commands)
          .contains(
              "VAULT_TOKEN=" + OpenBaoContainer.INTAKE_TOKEN + " " + MAVEN + " -Pintake",
              "VAULT_TOKEN=" + OpenBaoContainer.READER_TOKEN + " " + MAVEN + " -Preader");
    }

    @Test
    void names_the_tokens_openbao_init_creates() throws IOException {
      var init = Files.readString(Path.of("openbao-init.sh"), UTF_8);

      assertThat(init).contains("for app in intake reader;", "-id=\"pq-$app-dev-token\"");
      assertThat(List.of(OpenBaoContainer.INTAKE_TOKEN, OpenBaoContainer.READER_TOKEN))
          .containsExactly("pq-intake-dev-token", "pq-reader-dev-token");
    }

    @Test
    void submits_to_the_intakes_port_and_reads_from_the_readers() throws IOException {
      var intake = port(INTAKE_YML);
      var reader = port(READER_YML);

      assertThat(List.of(intake, reader)).containsExactly("8081", "8082");
      assertThat(commands)
          .contains(
              "curl -s -X POST localhost:" + intake + "/submissions \\",
              "curl -s localhost:" + reader + "/submissions/1");
      assertThat(readme).contains("127.0.0.1:" + intake, "127.0.0.1:" + reader);
    }

    @Test
    void looks_in_the_store_both_applications_use() throws IOException {
      var stores = List.of(resource(INTAKE_YML), resource(READER_YML));

      assertThat(stores)
          .allSatisfy(
              yaml -> assertThat(matches(STORE, yaml)).containsExactly("target/submissions"));
      assertThat(commands)
          .contains(
              "rm -rf examples/pq-intake/target/submissions",
              "cut -c1-40 examples/pq-intake/target/submissions/1.bulla");
    }
  }
}
