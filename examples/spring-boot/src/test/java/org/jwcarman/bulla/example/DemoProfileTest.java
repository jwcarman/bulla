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
import static org.assertj.core.api.Assertions.tuple;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.example.ConnectionController.ConnectionCreated;
import org.jwcarman.bulla.example.ConnectionController.NewConnection;
import org.jwcarman.bulla.example.ConnectionController.OpenedToken;
import org.jwcarman.bulla.example.ConnectionController.Refusal;
import org.jwcarman.bulla.example.ConnectionService.Listed;
import org.jwcarman.bulla.example.DemoController.Tampered;
import org.jwcarman.bulla.example.EnvelopeView.Slot;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.core.env.Environment;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.client.RestTestClient;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * The default profile, with no profile set: the demo, walked through as the README's "Try it in 60
 * seconds" does, plus the explorer page and every JSON endpoint it calls.
 */
@SpringBootTest(properties = "spring.datasource.url=jdbc:h2:mem:demo-profile")
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class DemoProfileTest {

  private static final String TOKEN = "gho_example";
  private static final String PROVIDER = "github";
  private static final String AT_OFFSET = "?offset={offset}";
  private static final String TOKEN_PATH = "/connections/{id}/token";
  private static final String ENVELOPE_PATH = "/connections/{id}/envelope";
  private static final String HEX_PATH = "/connections/{id}/envelope/hex";
  private static final String OPEN_AS_PATH = "/demo/connections/{id}/open-as/{otherId}";
  private static final String TAMPER_PATH = "/demo/connections/{id}/tamper";
  private static final String NOT_OPENED = "envelope could not be opened";
  private static final WriterView DEMO_WRITER = new WriterView(true, "demo-app", "ML-DSA-65");

  @Autowired private WebApplicationContext context;
  @Autowired private Environment environment;
  @Autowired private JdbcClient jdbc;
  @Autowired private DemoKeys keys;

  @Autowired
  @Qualifier("requestMappingHandlerMapping")
  private RequestMappingHandlerMapping mappings;

  private RestTestClient http;

  @BeforeEach
  void setUp() {
    jdbc.sql("delete from connection").update();
    http = RestTestClient.bindToApplicationContext(context).build();
  }

  private long store(String token) {
    var created =
        http.post()
            .uri("/connections")
            .contentType(MediaType.APPLICATION_JSON)
            .body(new NewConnection(PROVIDER, token))
            .exchange()
            .expectStatus()
            .isEqualTo(HttpStatus.CREATED)
            .returnResult(ConnectionCreated.class)
            .getResponseBody();
    assertThat(created).isNotNull();
    return created.id();
  }

  private <T> T get(Class<T> type, String uri, Object... variables) {
    return http.get()
        .uri(uri, variables)
        .exchange()
        .expectStatus()
        .isOk()
        .returnResult(type)
        .getResponseBody();
  }

  private String text(String uri, Object... variables) {
    return get(String.class, uri, variables);
  }

  private Refusal refused(String uri, Object... variables) {
    return http.get()
        .uri(uri, variables)
        .exchange()
        .expectStatus()
        .isEqualTo(HttpStatus.UNPROCESSABLE_CONTENT)
        .returnResult(Refusal.class)
        .getResponseBody();
  }

  private Tampered tamper(long id) {
    return http.post()
        .uri(TAMPER_PATH, id)
        .exchange()
        .expectStatus()
        .isOk()
        .returnResult(Tampered.class)
        .getResponseBody();
  }

  private byte[] stored(long id) {
    return Envelope.fromText(
        jdbc.sql("select access_token from connection where id = :id")
            .param("id", id)
            .query(String.class)
            .single());
  }

  @Test
  void the_default_profile_is_the_demo() {
    assertThat(environment.getActiveProfiles()).isEmpty();
    assertThat(environment.getDefaultProfiles()).containsExactly("demo");
  }

  @Nested
  class Moment_1_store_and_show_the_envelope {

    @Test
    void seals_to_a_classical_and_a_post_quantum_slot_signed_by_ml_dsa() {
      long id = store(TOKEN);

      var envelope = get(EnvelopeView.class, ENVELOPE_PATH, id);

      assertThat(envelope.id()).isEqualTo(id);
      assertThat(envelope.format()).isEqualTo("bulla1");
      assertThat(envelope.headerVersion()).isPositive();
      assertThat(envelope.cipher()).isEqualTo("AES-256-GCM");
      assertThat(envelope.frameSize()).isEqualTo(65536);
      assertThat(envelope.slots())
          .extracting(Slot::alg, Slot::kid, Slot::kind)
          .containsExactly(
              tuple("LOCAL-HKDF-SHA256", "demo-main", "classical"),
              tuple("ML-KEM-768", "demo-kem", "post-quantum"));
      assertThat(envelope.writer()).isEqualTo(DEMO_WRITER);
      assertThat(envelope.size()).isEqualTo(stored(id).length);
      assertThat(envelope.authenticated()).isFalse();
    }

    @Test
    void shows_the_raw_bytes_in_hex() {
      long id = store(TOKEN);

      var bytes = get(EnvelopeBytes.class, HEX_PATH, id);

      assertThat(bytes).isEqualTo(new EnvelopeBytes(id, stored(id).length, hex(stored(id))));
    }

    @Test
    void answers_not_found_for_an_unknown_record() {
      http.get().uri(ENVELOPE_PATH, 404).exchange().expectStatus().isNotFound();
      http.get().uri(HEX_PATH, 404).exchange().expectStatus().isNotFound();
    }
  }

  @Nested
  class Moment_2_read_it_back {

    @Test
    void opens_the_token_and_names_its_verified_writer() {
      long id = store(TOKEN);

      assertThat(get(OpenedToken.class, TOKEN_PATH, id))
          .isEqualTo(new OpenedToken(TOKEN, DEMO_WRITER));
    }
  }

  @Nested
  class Moment_3_context_binding {

    @Test
    void the_envelope_does_not_open_as_another_record() {
      long id = store(TOKEN);

      var refusal = refused(OPEN_AS_PATH, id, id + 1);

      assertThat(refusal.error()).isEqualTo(NOT_OPENED);
      assertThat(refusal.why()).contains("context");
    }

    @Test
    void it_opens_as_its_own_record() {
      long id = store(TOKEN);

      assertThat(get(OpenedToken.class, OPEN_AS_PATH, id, id))
          .isEqualTo(new OpenedToken(TOKEN, DEMO_WRITER));
    }

    @Test
    void an_unknown_record_is_not_found() {
      http.get().uri(OPEN_AS_PATH, 404, 1).exchange().expectStatus().isNotFound();
    }
  }

  @Nested
  class Moment_4_tamper {

    @Test
    void flipping_the_last_byte_makes_the_next_open_fail() {
      long id = store(TOKEN);
      byte[] before = stored(id);

      var tampered = tamper(id);

      byte[] after = stored(id);
      int offset = before.length - 1;
      assertThat(tampered)
          .isEqualTo(
              new Tampered(
                  id,
                  offset,
                  HexFormat.of().toHexDigits(before[offset]),
                  HexFormat.of().toHexDigits(after[offset])));
      assertThat(after[offset]).isEqualTo((byte) (before[offset] ^ 1));
      assertThat(refused(TOKEN_PATH, id)).isEqualTo(new Refusal(NOT_OPENED, null));
    }

    @Test
    void flips_the_byte_it_is_given() {
      long id = store(TOKEN);
      byte[] before = stored(id);

      var tampered =
          http.post()
              .uri(TAMPER_PATH + AT_OFFSET, id, 100)
              .exchange()
              .expectStatus()
              .isOk()
              .returnResult(Tampered.class)
              .getResponseBody();

      assertThat(tampered).extracting(Tampered::offset).isEqualTo(100);
      assertThat(stored(id)[100]).isEqualTo((byte) (before[100] ^ 1));
      refused(TOKEN_PATH, id);
    }

    @Test
    void refuses_an_offset_outside_the_envelope() {
      long id = store(TOKEN);
      int size = stored(id).length;

      for (int offset : new int[] {-1, size}) {
        http.post()
            .uri(TAMPER_PATH + AT_OFFSET, id, offset)
            .exchange()
            .expectStatus()
            .isBadRequest();
      }
      assertThat(get(OpenedToken.class, TOKEN_PATH, id).accessToken()).isEqualTo(TOKEN);
    }

    @Test
    void an_unknown_record_is_not_found() {
      http.post().uri(TAMPER_PATH, 404).exchange().expectStatus().isNotFound();
    }

    @Test
    void a_broken_header_cannot_be_shown() {
      long id = store(TOKEN);
      http.post().uri(TAMPER_PATH + "?offset=0", id).exchange().expectStatus().isOk();

      assertThat(refused(ENVELOPE_PATH, id)).isEqualTo(new Refusal(NOT_OPENED, null));
    }
  }

  @Nested
  class The_records_list {

    @Test
    void shows_each_record_and_whether_it_opens() {
      long current = store(TOKEN);
      long unreadable = store("xoxb-example");
      tamper(unreadable);

      assertThat(get(Listed[].class, "/connections"))
          .containsExactly(
              new Listed(current, PROVIDER, "current"),
              new Listed(unreadable, PROVIDER, "unreadable"));
    }
  }

  @Nested
  class No_secrets {

    /** Every form of the demo's private key material that could leak. */
    private List<String> secretForms() {
      List<byte[]> secrets =
          List.of(
              keys.main().settings().requireBase64("secret"),
              keys.kem().settings().requireBase64("private-key"),
              keys.signer().privateKey().orElseThrow());
      List<String> forms = new ArrayList<>();
      for (byte[] secret : secrets) {
        forms.add(Base64.getEncoder().encodeToString(secret));
        forms.add(Base64.getUrlEncoder().withoutPadding().encodeToString(secret));
        forms.add(hex(secret));
        forms.add(hex(secret).toUpperCase(Locale.ROOT));
      }
      return forms;
    }

    @Test
    void no_response_holds_key_material_and_only_the_token_endpoints_hold_the_plaintext() {
      long id = store(TOKEN);
      var tokenHex = hex(TOKEN.getBytes(UTF_8));
      var inspection =
          List.of(
              text(ENVELOPE_PATH, id),
              text(HEX_PATH, id),
              text("/connections"),
              text("/actuator/bulla"),
              text("/explorer/features"));
      var opened = List.of(text(TOKEN_PATH, id), text(OPEN_AS_PATH, id, id));

      for (String body : inspection) {
        assertThat(body).doesNotContain(TOKEN, tokenHex).doesNotContain(secretForms());
      }
      for (String body : opened) {
        assertThat(body).contains(TOKEN).doesNotContain(secretForms());
      }
    }
  }

  @Nested
  class Explorer_page {

    private static final Pattern ENDPOINT = Pattern.compile("'(/[^'\\s]*)'");

    private String resource(String name) throws IOException {
      return new ClassPathResource("static/" + name).getContentAsString(UTF_8);
    }

    @Test
    void is_served_with_its_script_and_styles() {
      var page = text("/index.html");

      assertThat(page)
          .contains("<title>Bulla explorer</title>", "explorer.js", "explorer.css")
          .doesNotContain("innerHTML");
      assertThat(text("/explorer.js")).contains("textContent");
      assertThat(text("/explorer.css")).isNotEmpty();
    }

    @Test
    void reports_the_demo_features() {
      assertThat(get(Features.class, "/explorer/features")).isEqualTo(new Features(true));
    }

    @Test
    void its_script_calls_only_endpoints_that_exist() throws IOException {
      Set<String> mapped =
          mappings.getHandlerMethods().keySet().stream()
              .flatMap(info -> info.getPatternValues().stream())
              .collect(Collectors.toSet());
      var matcher = ENDPOINT.matcher(resource("explorer.js"));
      List<String> called = new ArrayList<>();
      while (matcher.find()) {
        called.add(matcher.group(1));
      }

      assertThat(called)
          .contains(
              "/connections",
              TOKEN_PATH,
              ENVELOPE_PATH,
              HEX_PATH,
              OPEN_AS_PATH,
              TAMPER_PATH,
              "/maintenance/refresh",
              "/explorer/features",
              "/actuator/bulla");
      for (String endpoint : called) {
        if (endpoint.startsWith("/actuator/")) {
          http.get().uri(endpoint).exchange().expectStatus().isOk();
        } else {
          assertThat(mapped).as("a mapped endpoint").contains(endpoint);
        }
      }
    }

    @Test
    void never_writes_markup_from_data() throws IOException {
      assertThat(resource("explorer.js"))
          .doesNotContain("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write");
    }
  }

  private static String hex(byte[] bytes) {
    return HexFormat.of().formatHex(bytes);
  }
}
