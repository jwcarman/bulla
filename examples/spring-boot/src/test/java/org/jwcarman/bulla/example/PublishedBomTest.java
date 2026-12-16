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
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;

/**
 * Checks the BOM that is published: bulla-bom's flattened pom, the file flatten-maven-plugin writes
 * (at the location bulla-bom's pom sets) and install and deploy then use. A BOM that managed only
 * bulla-core, at an unresolved {@code ${project.version}}, once passed every other check. It runs
 * here because this module builds after bulla-bom (it depends on it) and is never published itself;
 * it runs in every build, the release's test step included.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class PublishedBomTest {

  private static final Path FLATTENED = Path.of("../../bulla-bom/.flattened-pom.xml");
  private static final String GROUP = "org.jwcarman.bulla";
  private static final List<String> LIBRARIES =
      List.of(
          "bulla-core",
          "bulla-aws-kms",
          "bulla-gcp-kms",
          "bulla-azure-keyvault",
          "bulla-openbao",
          "bulla-hibernate",
          "bulla-pkcs11",
          "bulla-bouncycastle",
          "bulla-test",
          "bulla-autoconfigure",
          "bulla-spring-boot-starter");

  private static String text;
  private static List<Managed> managed;

  /** One dependencyManagement entry. */
  private record Managed(String groupId, String artifactId, String version) {}

  @BeforeAll
  static void readTheFlattenedBom() throws IOException, ParserConfigurationException, SAXException {
    assertThat(FLATTENED).as("bulla-bom's flattened pom").isRegularFile();
    text = Files.readString(FLATTENED, UTF_8);
    var root =
        DocumentBuilderFactory.newInstance()
            .newDocumentBuilder()
            .parse(FLATTENED.toFile())
            .getDocumentElement();
    NodeList dependencies = root.getElementsByTagName("dependency");
    managed = new ArrayList<>();
    for (int i = 0; i < dependencies.getLength(); i++) {
      var dependency = (Element) dependencies.item(i);
      managed.add(
          new Managed(
              child(dependency, "groupId"),
              child(dependency, "artifactId"),
              child(dependency, "version")));
    }
  }

  private static String child(Element element, String name) {
    NodeList nodes = element.getElementsByTagName(name);
    return nodes.getLength() == 0 ? "" : nodes.item(0).getTextContent().strip();
  }

  @Test
  void manages_exactly_the_published_library_modules() {
    assertThat(text).containsOnlyOnce("<dependencyManagement>");
    assertThat(managed).extracting(Managed::groupId).containsOnly(GROUP);
    assertThat(managed)
        .extracting(Managed::artifactId)
        .containsExactlyInAnyOrderElementsOf(LIBRARIES);
  }

  @Test
  void gives_each_one_the_literal_project_version() {
    var version = System.getProperty("bulla.version");

    assertThat(version).isNotBlank();
    assertThat(managed).extracting(Managed::version).containsOnly(version);
  }

  @Test
  void has_no_placeholders() {
    assertThat(text).doesNotContain("${");
  }

  @Test
  void names_no_example_module() {
    assertThat(text).doesNotContain("bulla-example");
  }
}
