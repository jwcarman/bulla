# Sealed entity fields

A small patient service for several clinics. Each patient's SSN is a `@Sealed` field: the
`patient.ssn` column holds only a Bulla envelope, bound to the patient's id and clinic, and the
application reads and writes plain strings.

```java
@Entity
public class Patient extends BaseEntity {

  @TenantId private String clinic;

  private String name;

  @Sealed("patient.ssn")
  @Column(length = 1000)
  private String ssn;
}
```

What to look at:

- [`Patient`](src/main/java/org/jwcarman/bulla/example/hibernate/Patient.java): the sealed field.
  bulla-hibernate seals it as Hibernate writes the row and opens it as Hibernate loads it.
- [`ClinicResolver`](src/main/java/org/jwcarman/bulla/example/hibernate/ClinicResolver.java): the
  clinic comes from the `X-Clinic` header. Hibernate filters every query by it, and each SSN is
  bound to it, so one clinic's envelope won't open as another's.
- [`PatientService.refresh`](src/main/java/org/jwcarman/bulla/example/hibernate/PatientService.java):
  after a key rotation (`application-rotated.yml`), one batch of the refresh sweep reseals stale
  SSNs under the current key.
- [`bulla-bindings.txt`](src/test/resources/bulla-bindings.txt): what each sealed field is bound
  to. `PatientTest.sealed_bindings_are_unchanged` fails if a change would leave existing rows
  unreadable.

## Run it

You need Docker, for the tests and for the service's database.

```bash
../../mvnw verify
```

```bash
BULLA_MAIN_SECRET=$(openssl rand -base64 32) ../../mvnw spring-boot:run
```

`spring-boot:run` starts Postgres from [`compose.yaml`](compose.yaml), points the service at it,
and stops it when the service stops. The tests ignore it and use their own throwaway databases.

```bash
curl -H 'X-Clinic: north' -H 'Content-Type: application/json' \
  -d '{"name":"Ann","ssn":"123-45-6789"}' localhost:8080/patients
```
