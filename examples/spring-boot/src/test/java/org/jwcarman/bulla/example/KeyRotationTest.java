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

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.HeaderView;
import org.jwcarman.bulla.HeaderView.SlotView;
import org.jwcarman.bulla.example.ConnectionService.Listed;
import org.jwcarman.bulla.example.ConnectionService.Row;
import org.jwcarman.bulla.example.ConnectionService.Swept;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.jdbc.core.simple.JdbcClient;

/**
 * Key rotation as the README walks through it: the application runs with its env profile and its
 * master key from the environment, then again with more profiles added, against the same database.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class KeyRotationTest {

  private static final String ENV = "--spring.profiles.active=env";
  private static final String MAIN_SECRET = "--BULLA_MAIN_SECRET=" + secret();
  private static final String NEXT_SECRET = "--BULLA_NEXT_SECRET=" + secret();
  private static final String ROTATED = "--spring.profiles.active=env,rotated";
  private static final String ROTATED_AND_CIPHER = "--spring.profiles.active=env,rotated,cipher";
  private static final String GITHUB = "github";
  private static final String GITHUB_TOKEN = "gho_token";
  private static final String SLACK_TOKEN = "xoxb-token";
  private static final String STALE = "stale";
  private static final String CURRENT = "current";
  private static final List<String> MAIN = List.of("main-2026");
  private static final List<String> NEXT = List.of("next-2026");

  /** A fresh master key, as a deployment's environment supplies it. */
  private static String secret() {
    byte[] bytes = new byte[32];
    new SecureRandom().nextBytes(bytes);
    return Base64.getEncoder().encodeToString(bytes);
  }

  private static List<HeaderView> headers(ConfigurableApplicationContext app) {
    return Apps.storedTokens(app).stream().map(text -> Envelope.fromText(text).header()).toList();
  }

  /** The kid of every slot, row by row. */
  private static List<List<String>> kids(ConfigurableApplicationContext app) {
    return headers(app).stream()
        .map(header -> header.slots().stream().map(SlotView::kid).toList())
        .toList();
  }

  private static ConnectionService connections(ConfigurableApplicationContext app) {
    return app.getBean(ConnectionService.class);
  }

  /** A pass that found every one of {@code checked} rows current. */
  private static RefreshReport unchanged(int checked) {
    return new RefreshReport(checked, checked, 0, 0, 0, 0, 0, 0, List.of());
  }

  /** A pass that brought every one of {@code checked} stale rows fully up to date. */
  private static RefreshReport updated(int checked) {
    return new RefreshReport(checked, 0, checked, 0, 0, 0, 0, 0, List.of());
  }

  @Nested
  class A_new_key {

    @Test
    void is_reached_by_a_rewrap_that_keeps_every_token() {
      try (var before = Apps.start("new-key", ENV, MAIN_SECRET)) {
        long github = connections(before).create(GITHUB, GITHUB_TOKEN);
        long slack = connections(before).create("slack", SLACK_TOKEN);

        try (var after = Apps.start("new-key", ROTATED, MAIN_SECRET, NEXT_SECRET)) {
          var rotated = connections(after);
          assertThat(kids(after)).containsExactly(MAIN, MAIN);
          assertThat(rotated.list()).extracting(Listed::status).containsExactly(STALE, STALE);

          assertThat(rotated.refreshStale()).isEqualTo(updated(2));

          assertThat(kids(after)).containsExactly(NEXT, NEXT);
          assertThat(rotated.accessToken(github)).contains(GITHUB_TOKEN);
          assertThat(rotated.accessToken(slack)).contains(SLACK_TOKEN);
          assertThat(rotated.refreshStale()).isEqualTo(unchanged(2));
          assertThat(rotated.list()).extracting(Listed::status).containsExactly(CURRENT, CURRENT);
        }
      }
    }
  }

  @Nested
  class A_new_cipher {

    @Test
    void is_reached_by_a_reencrypt_which_a_rewrap_could_not_do() {
      try (var before = Apps.start("new-cipher", ENV, MAIN_SECRET)) {
        long github = connections(before).create(GITHUB, GITHUB_TOKEN);

        try (var after = Apps.start("new-cipher", ROTATED_AND_CIPHER, MAIN_SECRET, NEXT_SECRET)) {
          var rotated = connections(after);

          assertThat(rotated.refreshStale()).isEqualTo(updated(1));

          assertThat(headers(after))
              .singleElement()
              .returns("ChaCha20-Poly1305-SHA256", HeaderView::cipher);
          assertThat(kids(after)).containsExactly(NEXT);
          assertThat(rotated.accessToken(github)).contains(GITHUB_TOKEN);
          assertThat(rotated.refreshStale()).isEqualTo(unchanged(1));
        }
      }
    }
  }

  @Nested
  class A_new_key_and_a_new_signer {

    /** The JDK's X.509 prefix for an ML-DSA public key. */
    private static final int SPKI_PREFIX = 22;

    /** The seed is the tail of the JDK's seed-only PKCS#8 encoding. */
    private static final int SEED_LENGTH = 32;

    private static final KeyPair SIGNER_A = mlDsa();
    private static final KeyPair SIGNER_B = mlDsa();

    private static KeyPair mlDsa() {
      try {
        return KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
      } catch (NoSuchAlgorithmException e) {
        throw new IllegalStateException(e);
      }
    }

    private static String encode(byte[] bytes) {
      return Base64.getEncoder().encodeToString(bytes);
    }

    /**
     * One key of the app identity: the raw FIPS 204 public key and, on the signing key, the 32-byte
     * seed.
     */
    private static List<String> key(int index, String name, KeyPair pair, boolean signing) {
      byte[] spki = pair.getPublic().getEncoded();
      byte[] pkcs8 = pair.getPrivate().getEncoded();
      String prefix = "--bulla.signers.app.keys[" + index + "].";
      List<String> settings = new ArrayList<>();
      settings.add(prefix + "sid=signer-" + name);
      settings.add(prefix + "alg=ML-DSA-65");
      settings.add(
          prefix + "public-key=" + encode(Arrays.copyOfRange(spki, SPKI_PREFIX, spki.length)));
      if (signing) {
        settings.add(
            prefix
                + "private-key="
                + encode(Arrays.copyOfRange(pkcs8, pkcs8.length - SEED_LENGTH, pkcs8.length)));
      }
      return settings;
    }

    /**
     * Signing settings. Tests pass them as arguments; an application keeps them in application.yml,
     * where Bulla checks every property name.
     */
    private static String[] signing(List<String> base, List<List<String>> keys) {
      List<String> args = new ArrayList<>(base);
      args.add("--bulla.deployment=demo");
      args.add("--bulla.seal.signer=app");
      keys.forEach(args::addAll);
      return args.toArray(String[]::new);
    }

    @Test
    void takes_one_refresh_that_rewraps_and_resigns() {
      try (var before =
          Apps.start(
              "signer", signing(List.of(ENV, MAIN_SECRET), List.of(key(0, "a", SIGNER_A, true))))) {
        long github = connections(before).create(GITHUB, GITHUB_TOKEN);

        try (var after =
            Apps.start(
                "signer",
                signing(
                    List.of(ROTATED, MAIN_SECRET, NEXT_SECRET),
                    List.of(key(0, "b", SIGNER_B, true), key(1, "a", SIGNER_A, false))))) {
          var rotated = connections(after);

          assertThat(rotated.list()).extracting(Listed::status).containsExactly(STALE);
          assertThat(rotated.refreshStale()).isEqualTo(updated(1));
          assertThat(rotated.refreshStale()).isEqualTo(unchanged(1));

          assertThat(kids(after)).containsExactly(NEXT);
          assertThat(headers(after).getFirst().signer())
              .hasValueSatisfying(view -> assertThat(view.sid()).isEqualTo("signer-b"));
          assertThat(rotated.accessToken(github)).contains(GITHUB_TOKEN);
        }
      }
    }
  }

  @Nested
  class A_token_changed_during_a_refresh {

    @Test
    void is_not_overwritten_and_is_counted_as_changed_meanwhile() {
      try (var before = Apps.start("changed", ENV, MAIN_SECRET)) {
        long github = connections(before).create(GITHUB, GITHUB_TOKEN);
        connections(before).create("slack", SLACK_TOKEN);

        try (var after = Apps.start("changed", ROTATED, MAIN_SECRET, NEXT_SECRET)) {
          var read = new Row(github, Apps.storedTokens(after).getFirst());
          String newer = Apps.storedTokens(after).getLast();
          after
              .getBean(JdbcClient.class)
              .sql("update connection set access_token = :token where id = :id")
              .param("token", newer)
              .param("id", github)
              .update();

          assertThat(connections(after).refresh(read)).isEqualTo(new Swept.ChangedMeanwhile());
          assertThat(Apps.storedTokens(after).getFirst()).isEqualTo(newer);
        }
      }
    }
  }
}
