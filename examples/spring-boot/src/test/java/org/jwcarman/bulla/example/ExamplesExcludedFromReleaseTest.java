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

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.xml.sax.SAXException;

/**
 * No example may reach Maven Central. The central-publishing plugin bundles every reactor module,
 * and what keeps the examples out is the {@code excludeArtifacts} list in the root pom's release
 * profile, matched by exact artifactId. This fails the build when a module listed in {@code
 * examples/pom.xml}, or the examples aggregator itself, is missing from that list, so a new example
 * cannot be forgotten. It runs here because this module is never published, and runs in every
 * build, the release's test step included. The CI and publish workflows also check the staged
 * bundle itself against an allowlist ({@code .github/scripts/check-bundle.sh}).
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ExamplesExcludedFromReleaseTest {

  private static final Path ROOT_POM = Path.of("../../pom.xml");
  private static final Path EXAMPLES = Path.of("..");

  @Test
  void every_example_module_is_excluded_from_the_release_bundle()
      throws IOException, ParserConfigurationException, SAXException {
    var examples = new ArrayList<String>();
    var aggregator = parse(EXAMPLES.resolve("pom.xml"));
    examples.add(text(aggregator, "artifactId"));
    var modules = children(child(aggregator, "modules"), "module");
    assertThat(modules).as("the modules in examples/pom.xml").isNotEmpty();
    for (var module : modules) {
      examples.add(text(parse(EXAMPLES.resolve(module).resolve("pom.xml")), "artifactId"));
    }

    assertThat(excludedFromRelease())
        .as("excludeArtifacts in the root pom's release profile")
        .containsAll(examples);
  }

  private static List<String> excludedFromRelease()
      throws IOException, ParserConfigurationException, SAXException {
    var profiles = child(parse(ROOT_POM), "profiles");
    for (var profile : elements(profiles, "profile")) {
      if (!"release".equals(text(profile, "id"))) {
        continue;
      }
      for (var plugin : elements(child(child(profile, "build"), "plugins"), "plugin")) {
        if ("central-publishing-maven-plugin".equals(text(plugin, "artifactId"))) {
          return children(
              child(child(plugin, "configuration"), "excludeArtifacts"), "excludeArtifact");
        }
      }
    }
    return List.of();
  }

  private static Element parse(Path pom)
      throws IOException, ParserConfigurationException, SAXException {
    assertThat(pom).isRegularFile();
    return DocumentBuilderFactory.newInstance()
        .newDocumentBuilder()
        .parse(pom.toFile())
        .getDocumentElement();
  }

  /** The direct child element with this name; there must be exactly one. */
  private static Element child(Element parent, String name) {
    var found = elements(parent, name);
    assertThat(found).as("<%s> in <%s>", name, parent.getTagName()).hasSize(1);
    return found.getFirst();
  }

  private static String text(Element parent, String name) {
    return child(parent, name).getTextContent().strip();
  }

  /** The text of every direct child element with this name. */
  private static List<String> children(Element parent, String name) {
    return elements(parent, name).stream().map(e -> e.getTextContent().strip()).toList();
  }

  /** Direct children only: getElementsByTagName would also find the parent's artifactId. */
  private static List<Element> elements(Element parent, String name) {
    var found = new ArrayList<Element>();
    for (Node n = parent.getFirstChild(); n != null; n = n.getNextSibling()) {
      if (n instanceof Element e && name.equals(e.getTagName())) {
        found.add(e);
      }
    }
    return found;
  }
}
