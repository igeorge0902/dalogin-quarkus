# dalogin-quarkus

Authentication and session gateway for the Cinemas booking platform. Migrated from WildFly to Quarkus with `quarkus-undertow` (servlet-based).

## What it does

- **Login** — HMAC-SHA512 handshake (`POST /login/HelloWorld`), password verification via stored procedure, session creation with XSRF-TOKEN generation.
- **Session management** — HTTP sessions with JSESSIONID, X-Token (token2), and AES-encrypted XSRF-TOKEN cookies.
- **User retrieval** — `GET /login/admin` validates session + XSRF, then proxies to `mbook-quarkus` via `ServiceClient` to fetch the user profile.
- **Registration** — Voucher-based (`/Registration`) and open (`/RegistrationWithoutVoucher`) user sign-up with email activation flow.
- **Password reset** — Forgot-password email flow (`/ChangePassword` → `/ChangePasswordCode` → `/ChangePasswordNewPassword`).
- **Proxy to mbooks** — `CheckOut`, `GetAllPurchases`, `ManagePurchases` forward requests to the booking service, injecting session-derived headers.
- **Static UI** — AngularJS 1.x login/register/movies pages served from `src/main/resources/META-INF/resources/film-review/`.

## Web UI flow (film-review)

- Canonical flow: `#/login` → `#/movies` → `#/venues/:movieId` → `#/dates/:locationId/:movieId` → `#/checkout`.
- Browser entrypoint: `/login/film-review/` (use `#/...` routes, not `#!/...`).
- Default Angular route redirects to `#/login`.
- After successful login (`POST /login/HelloWorld`), `LoginController` navigates to `#/movies`.
- Shared web basket/navigation state is frontend-managed via `StateService` in `film-review/app.js`.
- Legacy login/register scripts are consolidated under `src/main/resources/META-INF/resources/film-review/jsR/` and loaded from `/login/film-review/jsR/...`.

## Web proxy endpoints used by AngularJS UI

| Path | Method | Downstream target | Purpose |
|------|--------|-------------------|---------|
| `/login/HelloWorld` | POST | local auth gateway | login + session bootstrap |
| `/login/CheckOut` | GET | mbooks payment client token | fetch Braintree client token |
| `/login/CheckOut` | POST | mbooks full checkout | submit nonce + seats payload |
| `/login/GetAllPurchases` | GET | mbooks purchases | list user purchases |
| `/login/ManagePurchases` | GET | mbooks purchase details | list tickets by purchaseId |
| `/login/ManagePurchases` | POST | mbooks purchase actions | cancel tickets / delete purchase |

## Architecture

```
Client (iOS / Web)
  │  HMAC-SHA512 handshake
  ▼
dalogin (:8080, /login)
  ├── HelloWorld servlet ── MySQL login_ (get_hash, insert_device_, get_token2)
  ├── AuthFilter ── validates XSRF-TOKEN cookie
  ├── AdminServlet ── ServiceClient → mbook /rest/user/{user}/{token1}
  └── CheckOut/Purchases ── ServiceClient → mbooks /rest/book/...
```

## Key components

| Component | Purpose |
|-----------|---------|
| `HelloWorld` servlet | Login entry point — HMAC verification, session + token creation |
| `AuthFilter` | Guards `/admin`, `/CheckOut`, `/GetAllPurchases`, `/ManagePurchases`, `/logout` — checks session + XSRF cookie |
| `ServiceClient` | RESTEasy client that proxies requests to mbook/mbooks with forwarded headers (X-Token, Ciphertext, cookies, uuid, token2, TIME_) |
| `AccountManager`, `VoucherManager`, `DeviceSessionManager`, `PasswordResetManager` | CDI-injected persistence beans (`persistence/...`) wrapping stored-procedure calls to `login_`; standalone operations acquire resources from the injected `DataSource`, while connection-scoped methods leave lifecycle and transaction ownership to the caller |
| `CryptoService` | Stateless CDI bean for AES encrypt/decrypt, injected wherever a Servlet/filter previously held a mutable `AesUtil`/`Cipher` field |
| `SystemConstants` | Centralized config — `getServiceUrl()` (from `WILDFLY_URL` env var) |

## Database

Uses MySQL schema **`login_`** (not `login`) via raw JDBC and stored procedures. The schema
source is [`k8infra/mysql_8/login.sql`](https://github.com/igeorge0902/k8infra/blob/master/mysql_8/login.sql).

Key tables: `logins`, `devices`, `device_states`, `Last_seen`, `Tokens`, `vouchers`, `voucher_states`, `forgotPsw`.

## Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `QUARKUS_DATASOURCE_JDBC_URL` | `jdbc:mysql://localhost:3306/login_` | JDBC URL for the login_ database (Quarkus Agroal datasource, injected into the persistence Manager beans) |
| `QUARKUS_DATASOURCE_USERNAME` / `QUARKUS_DATASOURCE_PASSWORD` | — | Datasource credentials |
| `WILDFLY_URL` | `http://localhost` | Downstream base URL; the gateway appends `/mbook-1` or `/mbooks-1`. In Kubernetes this points to the Apache proxy. The name is retained for compatibility. |

## Build & Run

Run these commands from this module's directory:

```bash
./mvnw quarkus:dev                    # dev mode on port 8080
./mvnw test                           # run the module tests
./mvnw package -DskipTests            # package for container
podman build -t dalogin-quarkus:local .
```

`./mvnw test` includes `src/test/java/com/dalogin/servlets/LoginFlowTest.java`.
Its successful login flows require a reachable MySQL instance with the `login_` schema
and a test user matching the constants in that test. The default datasource URL is
`jdbc:mysql://localhost:3306/login_`; configure datasource credentials for your environment.
These flows create or update login/session data, so use a suitable test database.

The login-to-admin flow needs reachable mbook to retrieve the user. `WILDFLY_URL` defaults
to `http://localhost`, so the gateway targets `http://localhost/mbook-1` (port 80): provide
a local proxy there, or set `WILDFLY_URL` to the base address of an mbook endpoint serving
`/mbook-1` (for example, `http://localhost:8888` when mbook is configured on that port).
The admin test only checks that the session was not rejected; it does not assert successful
downstream user retrieval.

The datasource URL is configured with `QUARKUS_DATASOURCE_JDBC_URL`; supply database
credentials through runtime configuration, not this README. Login and session persistence
uses the `login_` schema. Device/session establishment shares one connection and transaction
through token lookup; connection-scoped persistence methods leave commit/close ownership to
that transaction.

## Part of the Cinemas platform

| Service | Repo | Role |
|---------|------|------|
| **dalogin-quarkus** | this repo | Auth gateway |
| mbook-quarkus | [igeorge0902/mbook-quarkus](https://github.com/igeorge0902/mbook-quarkus) | User/device/news API |
| mbooks-quarkus | [igeorge0902/mbooks-quarkus](https://github.com/igeorge0902/mbooks-quarkus) | Movie/booking/payment API |
| simple-service-webapp-quarkus | [igeorge0902/simple-service-webapp-quarkus](https://github.com/igeorge0902/simple-service-webapp-quarkus) | Image server |
| k8infra | [igeorge0902/k8infra](https://github.com/igeorge0902/k8infra) | Kubernetes manifests, SQL fixes, deploy runbook |
