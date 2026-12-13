# Examples

## Spring Boot

[`examples/spring-boot`](https://github.com/jwcarman/bulla/tree/main/examples/spring-boot)
is a runnable Spring Boot application to copy from. It stores access tokens for third-party
APIs, each sealed with Bulla in its database column, and shows:

- **A sealed column bound to its row.** The row is inserted first so its id exists, then the
  token is sealed under `Context.of("connection", id)` and stored in
  [text form](operations.md#text-form). A token copied onto another row doesn't open.
- **Rotation driven by staleness.** A maintenance endpoint opens each token and applies the
  fix `Opened.staleness()` names (rewrap, reencrypt or resign), storing the result only if
  the row hasn't changed meanwhile. The README walks through adding a key, making the old
  one `decrypt-only`, changing the cipher, and retiring the old key once nothing is stale.
- **A real key service.** The `openbao` profile seals with a key in
  [OpenBao Transit](backends/openbao.md), using a dev server from `compose.yaml`; only the
  configuration changes.
- **No keys in configuration.** The `demo` profile generates its key at startup, the default
  profile reads it from the environment or a mounted secret, and the `vault` profile loads a
  local secret, an ML-KEM-768 key and an ML-DSA-65 signer from OpenBao KV through Spring
  Cloud Vault, sealing to both keys with a signature. See [Where secrets live](secrets.md).
- **What Bulla uses, at a glance.** The `demo` profile, and only it, turns on the read-only
  [`bulla` actuator endpoint](spring-boot.md#actuator-endpoint) at `/actuator/bulla`: a dev
  convenience. In production keep that endpoint internal.

Both OpenBao profiles are tested end to end against a real OpenBao with Testcontainers.

It uses Spring Boot web, `JdbcClient` and an H2 database, and only Bulla's public API and
`bulla.*` properties. The `demo` profile runs with zero setup:

```bash
./mvnw -B install -DskipTests
./mvnw -pl examples/spring-boot spring-boot:run -Dspring-boot.run.profiles=demo
```

The example's README has the `curl` commands, the rotation walkthrough and the steps for
both OpenBao profiles. The example is part of Bulla's build, so it always compiles and its tests run against
the current code, but it is never published.
