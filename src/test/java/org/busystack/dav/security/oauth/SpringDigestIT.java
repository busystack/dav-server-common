package org.busystack.dav.security.oauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.nio.file.Path;
import org.busystack.dav.testing.TestTls;
import org.busystack.dav.security.DigestCredentials;
import org.busystack.dav.identity.IdentityConfiguration;
import org.busystack.dav.identity.IdentityMigrations;
import org.busystack.dav.security.DavProfile;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Principal;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import org.busystack.dav.account.AccountService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.crypto.keygen.Base64StringKeyGenerator;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Seeds completed interactive grants; tests actual HTTP token/DAV boundaries, not WebAuthn login.
 */
@SpringBootTest(classes = SpringDigestIT.Application.class,
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = {
      "busystack.public-base-url=https://calendar.example/team",
      "busystack.issuer=https://calendar.example/team",
      "server.ssl.enabled=true", "busystack.dav.digest-enabled=true",
      "spring.session.jdbc.initialize-schema=never",
      "spring.autoconfigure.exclude=org.springframework.boot.security.oauth2.server.authorization.autoconfigure.servlet.OAuth2AuthorizationServerJwtAutoConfiguration"
    })

@org.springframework.test.annotation.DirtiesContext(
    classMode = org.springframework.test.annotation.DirtiesContext.ClassMode.AFTER_CLASS)
@Testcontainers
class SpringDigestIT {
  @org.springframework.boot.autoconfigure.EnableAutoConfiguration
  @org.springframework.context.annotation.Configuration(proxyBeanMethods = false)
  @Import({IdentityConfiguration.class, org.busystack.dav.management.AccountPageAdvice.class,
      org.busystack.dav.management.AccountHome.class, Probe.class})
  static class Application {
    @Bean
    DavProfile davProfile() {
      return new DavProfile(Set.of("GET","POST","OPTIONS","HEAD"), Set.of(), Set.of("/api/v1"));
    }
    @Bean
    org.springframework.boot.flyway.autoconfigure.FlywayMigrationStrategy migration(javax.sql.DataSource db) {
      return ignored -> IdentityMigrations.migrate(db, () -> {}, () -> {});
    }
  }

  @RestController
  static class Probe {
    @GetMapping({"/dav/probe/{name}", "/api/v1/probe/{name}"})
    String identity(Principal principal) { return principal.getName(); }
  }
  @Autowired DigestCredentials digests;
  @Container
  static final PostgreSQLContainer POSTGRES =
      org.busystack.dav.testing.LoopbackContainers.postgres();

  @DynamicPropertySource
  static void database(DynamicPropertyRegistry registry) {
    registry.add("server.ssl.key-store", () -> TestTls.instance().keyStore());
    registry.add("server.ssl.key-store-password", () -> TestTls.instance().password());
    registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
    registry.add("spring.datasource.username", POSTGRES::getUsername);
    registry.add("spring.datasource.password", POSTGRES::getPassword);
  }

  private static final String CALLBACK = "http://127.0.0.1:34567/callback";
  private static final String VERIFIER =
      "valid-code-verifier-for-native-client-01234567890123456789";
  private final HttpClient http =
      HttpClient.newBuilder().sslContext(TestTls.instance().context())
          .connectTimeout(Duration.ofSeconds(10))
          .followRedirects(HttpClient.Redirect.NEVER)
          .build();
  private final JsonMapper json = JsonMapper.builder().build();
  @Autowired AccountService accounts;
  @Autowired OAuthClientService clients;
  @Autowired RegisteredClientRepository registrations;
  @Autowired OAuth2AuthorizationService authorizations;
  @Autowired RefreshFamilyStore families;
  @Autowired JdbcTemplate jdbc;
  @Autowired org.springframework.transaction.PlatformTransactionManager transactions;
  @Autowired org.busystack.dav.security.session.ClientAccessRevocation clientAccess;
  @LocalServerPort int port;
  UUID administrator, account;

  @BeforeEach
  void prepare() {
    jdbc.execute(
        "TRUNCATE oauth2_authorization_consent,oauth2_authorization,oauth2_registered_client CASCADE");

    administrator =
        accounts.provision(
            "oauth-admin", "OAuth administrator", "correct horse battery staple", true);
    account = accounts.provision("oauth-user", "OAuth user", "correct horse battery staple", false);
    clients.registerNative(administrator, "native-http", "Native HTTP test", Set.of(CALLBACK));
  }

  private void verifyExpiryAcrossCredentialLock(UUID credential) throws Exception {
    var principal = org.springframework.security.authentication.UsernamePasswordAuthenticationToken
        .authenticated(account.toString(), null, java.util.List.of(
            new org.springframework.security.core.authority.SimpleGrantedAuthority("DAV")));
    principal.setDetails(credential);
    java.util.function.BooleanSupplier check = () ->
        org.busystack.dav.security.CurrentClient.current(principal, account, jdbc, null);
    var boundary = new org.springframework.transaction.support.TransactionTemplate(transactions);
    var worker = java.util.concurrent.Executors.newSingleThreadExecutor();
    try {
      jdbc.update("UPDATE dav_credentials SET expires_at=clock_timestamp()+interval '5 seconds' WHERE id=?", credential);
      assertThat(check.getAsBoolean()).isTrue();
      var waiting = boundary.execute(status -> {
        jdbc.queryForObject("SELECT id FROM dav_credentials WHERE id=? FOR UPDATE", UUID.class, credential);
        var result = worker.submit(check::getAsBoolean);
        // Do not modify this row during the wait. An UPDATE could cause predicate re-evaluation.
        boolean blocked = false;
        long end = System.nanoTime() + Duration.ofSeconds(12).toNanos();
        while (System.nanoTime()<end) {
          blocked |= Boolean.TRUE.equals(jdbc.queryForObject(
              "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))",
              Boolean.class));
          if (Boolean.TRUE.equals(jdbc.queryForObject(
              "SELECT expires_at<=clock_timestamp() FROM dav_credentials WHERE id=?", Boolean.class, credential))) {
            assertThat(blocked).isTrue();
            return result;
          }
          java.util.concurrent.locks.LockSupport.parkNanos(25_000_000L);
        }
        throw new AssertionError("Database clock did not reach expiry");
      });
      assertThat(waiting.get(10, java.util.concurrent.TimeUnit.SECONDS)).isFalse();
    } finally {
      worker.shutdownNow();
      jdbc.update("UPDATE dav_credentials SET expires_at=clock_timestamp()+interval '15 minutes' WHERE id=?", credential);
    }
  }

  @Test
  void individualGrantsShareOneHttpsEndpointAndKeepIndependentLifetimes() throws Exception {
    var issued = digests.issue(account, "Digest client", Instant.now().plusSeconds(900));
    var basic = accounts.issueDavCredential(account, "Basic client", Instant.now().plusSeconds(900));
    verifyExpiryAcrossCredentialLock(basic.id());
    var grant = exchange(seedCode());
    assertThat(grant.statusCode()).isEqualTo(200);
    String bearer = "Bearer " + json.readTree(grant.body()).path("access_token").asString();
    String familyId = jdbc.queryForObject("SELECT authorization_id FROM oauth_refresh_families", String.class);
    new org.springframework.transaction.support.TransactionTemplate(transactions)
        .executeWithoutResult(status -> {
          assertThat(families.isActive(familyId)).isTrue();
          // The instant lies after transaction start and before the final check.
          jdbc.update("UPDATE oauth_refresh_families SET expires_at=clock_timestamp() WHERE authorization_id=?", familyId);
          assertThat(families.isActive(familyId)).isFalse();
          status.setRollbackOnly();
        });
    assertThat(families.isActive(familyId)).isTrue();
    String password = "Basic " + Base64.getEncoder().encodeToString(
        ("oauth-user:" + basic.secret()).getBytes(StandardCharsets.US_ASCII));
    String path = "/dav/probe/a%20b?view=1&item=x%2By";
    var proxy = proxy();
    try {
      String url = "https://127.0.0.1:" + proxy.getAddress().getPort() + "/team" + path;
      assertThat(curl(url, issued)).isEqualTo(account + " 200");
      for (String header : List.of(password, bearer)) {
        var response = http.send(HttpRequest.newBuilder(URI.create(url))
            .header("Authorization", header).build(), HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo(account.toString());
      }
      var api = base() + "/api/v1/probe/value";
      assertThat(curl(api, issued)).isEqualTo(account + " 200");
      for (String header : List.of(password, bearer)) {
        var response = http.send(HttpRequest.newBuilder(URI.create(api))
            .header("Authorization", header).build(), HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo(account.toString());
      }
      accounts.revokeDav(account, issued.id());
      assertThat(curl(url, issued)).endsWith(" 401");
      assertThat(http.send(HttpRequest.newBuilder(URI.create(url)).header("Authorization", password)
          .build(), HttpResponse.BodyHandlers.discarding()).statusCode()).isEqualTo(200);
      accounts.revokeDav(account, basic.id());
      assertThat(http.send(HttpRequest.newBuilder(URI.create(url)).header("Authorization", password)
          .build(), HttpResponse.BodyHandlers.discarding()).statusCode()).isEqualTo(401);
      assertThat(http.send(HttpRequest.newBuilder(URI.create(url)).header("Authorization", bearer)
          .build(), HttpResponse.BodyHandlers.discarding()).statusCode()).isEqualTo(200);
    } finally {
      proxy.stop(0);
    }
  }

  private com.sun.net.httpserver.HttpsServer proxy() throws Exception {
    var tls = TestTls.instance();
    var keys = java.security.KeyStore.getInstance("PKCS12");
    try (var input = java.nio.file.Files.newInputStream(Path.of(URI.create(tls.keyStore())))) {
      keys.load(input, tls.password().toCharArray());
    }
    var factory = javax.net.ssl.KeyManagerFactory.getInstance(
        javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm());
    factory.init(keys, tls.password().toCharArray());
    var context = javax.net.ssl.SSLContext.getInstance("TLS");
    context.init(factory.getKeyManagers(), null, null);
    var proxy = com.sun.net.httpserver.HttpsServer.create(
        new java.net.InetSocketAddress("127.0.0.1", 0), 0);
    proxy.setHttpsConfigurator(new com.sun.net.httpserver.HttpsConfigurator(context));
    proxy.createContext("/team/dav/", exchange -> {
      try (exchange) {
        var upstream = HttpRequest.newBuilder(URI.create(
            "https://127.0.0.1:" + port + exchange.getRequestURI().toASCIIString()));
        var auth = exchange.getRequestHeaders().getFirst("Authorization");
        if (auth != null) upstream.header("Authorization", auth);
        var reply = http.send(upstream.build(), HttpResponse.BodyHandlers.ofByteArray());
        for (String challenge : reply.headers().allValues("WWW-Authenticate"))
          exchange.getResponseHeaders().add("WWW-Authenticate", challenge);
        exchange.sendResponseHeaders(reply.statusCode(), reply.body().length);
        exchange.getResponseBody().write(reply.body());
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
        throw new java.io.IOException(interrupted);
      }
    });
    proxy.start();
    return proxy;
  }

  private String seedCode() throws Exception {
    return seedCode(
        jdbc.queryForObject("SELECT security_epoch FROM accounts WHERE id=?", UUID.class, account));
  }

  private String seedCode(UUID capturedEpoch) throws Exception {
    var client = registrations.findByClientId("native-http");
    var user =
        User.withUsername("oauth-user")
            .password(accounts.find(account).passwordHash())
            .roles("USER")
            .build();
    var authentication =
        UsernamePasswordAuthenticationToken.authenticated(
            user,
            null,
            List.of(
                new SimpleGrantedAuthority("ROLE_USER"),
                org.busystack.dav.security.session.SessionSecurity.authority(capturedEpoch),
                FactorGrantedAuthority.fromAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY),
                FactorGrantedAuthority.fromAuthority(FactorGrantedAuthority.WEBAUTHN_AUTHORITY)));
    String challenge =
        Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(
                MessageDigest.getInstance("SHA-256")
                    .digest(VERIFIER.getBytes(StandardCharsets.US_ASCII)));
    var request =
        OAuth2AuthorizationRequest.authorizationCode()
            .authorizationUri("https://calendar.example/team/oauth2/authorize")
            .clientId("native-http")
            .redirectUri(CALLBACK)
            .scopes(Set.of("dav"))
            .additionalParameters(
                Map.of("code_challenge", challenge, "code_challenge_method", "S256"))
            .build();
    var code =
        new OAuth2AuthorizationCode(
            new Base64StringKeyGenerator(Base64.getUrlEncoder().withoutPadding(), 32).generateKey(),
            Instant.now(),
            Instant.now().plusSeconds(60));
    authorizations.save(
        OAuth2Authorization.withRegisteredClient(client)
            .principalName("oauth-user")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .authorizedScopes(Set.of("dav"))
            .attribute(Principal.class.getName(), authentication)
            .attribute(OAuth2AuthorizationRequest.class.getName(), request)
            .token(code)
            .build());
    return code.getTokenValue();
  }

  private HttpResponse<String> exchange(String code) throws Exception {
    return post(
        "/oauth2/token",
        Map.of(
            "grant_type",
            "authorization_code",
            "client_id",
            "native-http",
            "redirect_uri",
            CALLBACK,
            "code",
            code,
            "code_verifier",
            VERIFIER));
  }

  private HttpResponse<String> post(String path, Map<String, String> parameters) throws Exception {
    return post(path, form(parameters));
  }

  private HttpResponse<String> post(String path, String form) throws Exception {
    return http.send(
        HttpRequest.newBuilder(URI.create(base() + path))
            .timeout(Duration.ofSeconds(15))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(form))
            .build(),
        HttpResponse.BodyHandlers.ofString());
  }

  private static String form(Map<String, String> parameters) {
    return parameters.entrySet().stream()
        .map(
            e ->
                URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8)
                    + "="
                    + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8))
        .collect(Collectors.joining("&"));
  }

  private String base() {
    return "https://127.0.0.1:" + port + "/team";
  }

  private String curl(String url, DigestCredentials.Issued issued) throws Exception {
    Path ca = Path.of(URI.create(TestTls.instance().keyStore())).resolveSibling("ca.pem");
    var process = new ProcessBuilder("curl", "-q", "--digest", "--cacert", ca.toString(),
        "--config", "-", "--max-time", "12", "--silent", "--write-out", " %{http_code}", url).start();
    try (var stdin = process.getOutputStream()) {
      stdin.write(("user = \"" + issued.login() + ":" + issued.secret() + "\"\n")
          .getBytes(StandardCharsets.US_ASCII));
    }
    var result = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    assertThat(process.waitFor()).isZero();
    return result;
  }
}
