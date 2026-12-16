# Sealed entity fields

A small patient service for several clinics. Each patient's SSN is a `@Sealed` field: the
`patient.ssn` column holds only a Bulla envelope, bound to the patient's id and clinic, and the
application reads and writes plain strings.

```java
@Entity
@Audited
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
  after a key rotation (`application-rotated.yml`), the refresh sweep reseals stale SSNs under the
  current key, one batch at a time; each batch starts after the last id the one before it read.
- [`PatientService.history`](src/main/java/org/jwcarman/bulla/example/hibernate/PatientService.java):
  `Patient` is `@Audited`, so Envers keeps every version in `patient_aud`. bulla-hibernate seals
  its `ssn` column with the same binding as the patient's and opens it when Envers reads it back,
  so the history shows each SSN while the table holds only envelopes. The refresh sweep reseals
  only `patient`: history stays sealed under the key that wrote it, so keep old keys as
  decrypt-only for as long as you keep history.
- [`bulla-bindings.txt`](src/test/resources/bulla-bindings.txt): what each sealed field is bound
  to. `PatientTest.sealed_bindings_are_unchanged` fails if a change would leave existing rows
  unreadable.

## Run it

You need Docker, for the tests and for the service's database.

```bash
../../mvnw verify
```

Make the service's key once, in the shell you'll run it from, then start it:

```bash
export BULLA_MAIN_SECRET=$(openssl rand -base64 32)
```

```bash
../../mvnw spring-boot:run
```

`spring-boot:run` starts Postgres from [`compose.yaml`](compose.yaml) and points the service at
it. Postgres keeps running after the service stops, so you can look at the tables from your IDE:

| Setting | Value |
|---|---|
| URL | `jdbc:postgresql://localhost:15432/patients` |
| User | `patients` |
| Password | `patients` |

Rows are sealed under that key. Start the service with a different key (from a new shell, say)
and they won't open: that's Bulla refusing values it has no key for. `docker compose down`, in
this directory, stops Postgres and deletes its data, for a fresh start. The tests ignore it and
use their own throwaway databases.

Admit a patient, correct the SSN, and read the history:

```bash
curl -H 'X-Clinic: north' -H 'Content-Type: application/json' \
  -d '{"name":"Ann","ssn":"123-45-6789"}' localhost:8080/patients
curl -X PUT -H 'X-Clinic: north' -H 'Content-Type: text/plain' \
  -d '987-65-4321' localhost:8080/patients/<id>/ssn
curl -H 'X-Clinic: north' localhost:8080/patients/<id>/history
```

Then compare with the tables: `select ssn from patient` and `select ssn from patient_aud` show
only `bulla1.` envelopes.
