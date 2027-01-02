package org.busystack.dav.security;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.busystack.dav.identity.IdentityMigrations;
import org.busystack.dav.testing.LoopbackContainers;
import org.busystack.dav.testing.TestTls;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

@Testcontainers
class DavDigestIT {
  @Container static final PostgreSQLContainer POSTGRES = LoopbackContainers.postgres();
  @TempDir Path base;

  @Test
  void trustedHttpsAndDurablePolicyAcrossContainerRestart() throws Exception {
    var data = new DriverManagerDataSource(POSTGRES.getJdbcUrl(),
        POSTGRES.getUsername(), POSTGRES.getPassword());
    IdentityMigrations.migrate(data, () -> {}, () -> {});
    var jdbc = new JdbcTemplate(data);
    var owner = UUID.randomUUID();
    jdbc.update("INSERT INTO public.accounts(id,username,display_name) VALUES (?,'dana','Dana')", owner);
    var fresh = new AtomicBoolean(true);
    var credentials = new DigestCredentials(jdbc, id -> fresh.get() && owner.equals(id));
    var issued = credentials.issue(owner, "fixture", Instant.now().plusSeconds(3600));
    var client = HttpClient.newBuilder().sslContext(TestTls.instance().context()).build();
    for (String prefix : new String[]{"", "/team"}) {
      var server = start(prefix, credentials);
      try {
        var url = "https://127.0.0.1:" + server.getConnector().getLocalPort() + prefix;
        var dav = url + "/dav/a%20b?read=1";
        var challenge = client.send(HttpRequest.newBuilder(URI.create(dav)).build(),
            HttpResponse.BodyHandlers.discarding());
        assertThat(challenge.statusCode()).isEqualTo(401);
        var methods = challenge.headers().allValues("WWW-Authenticate");
        assertThat(methods).anyMatch(v -> v.startsWith("Digest ") && v.contains("algorithm=SHA-256"));
        assertThat(methods).noneMatch(v -> v.contains("MD5"));
        assertThat(methods).anyMatch(v -> v.startsWith("Basic ")).contains("Bearer");
        assertThat(challenge.headers().allValues("Set-Cookie")).isEmpty();
        assertThat(curl(dav, issued)).isEqualTo(owner + "/" + issued.id() + " 200");
        for (String other : new String[]{"Basic", "Bearer"}) {
          var pass = HttpRequest.newBuilder(URI.create(dav)).header("Authorization", other + " fixture").build();
          assertThat(client.send(pass, HttpResponse.BodyHandlers.ofString()).body())
              .isEqualTo("downstream");
        }
        assertThat(client.send(HttpRequest.newBuilder(URI.create(url + "/portal")).build(),
            HttpResponse.BodyHandlers.ofString()).body()).isEqualTo("downstream");
        fresh.set(false);
        assertThat(curl(dav, issued)).endsWith(" 401");
        fresh.set(true);
        if (!prefix.isEmpty()) {
          var second = credentials.issue(owner, "expiry", Instant.now().plusSeconds(3600));
          jdbc.update("UPDATE public.dav_credentials SET created_at=now()-interval '1 day', expires_at=now()-interval '1 second' WHERE id=?", second.id());
          assertThat(curl(dav, second)).endsWith(" 401");
          jdbc.update("UPDATE public.dav_credentials SET revoked_at=now() WHERE id=?", issued.id());
          assertThat(curl(dav, issued)).endsWith(" 401");
        }
      } finally {
        server.stop();
        server.destroy();
      }
    }
  }

  private Tomcat start(String prefix, DigestCredentials credentials) throws Exception {
    var tls = TestTls.instance();
    var server = new Tomcat();
    server.setBaseDir(base.resolve("work" + prefix.length()).toString());
    server.setPort(0);
    var connector = server.getConnector();
    connector.setProperty("address", "127.0.0.1");
    connector.setSecure(true);
    connector.setScheme("https");
    connector.setProperty("SSLEnabled", "true");
    var config = new SSLHostConfig();
    var cert = new SSLHostConfigCertificate(config, SSLHostConfigCertificate.Type.EC);
    cert.setCertificateKeystoreFile(Path.of(URI.create(tls.keyStore())).toString());
    cert.setCertificateKeystoreType("PKCS12");
    cert.setCertificateKeystorePassword(tls.password());
    config.addCertificate(cert);
    connector.addSslHostConfig(config);
    var context = server.addContext(prefix, base.toString());
    var digest = new DavDigest(credentials, path -> path.startsWith("/dav/"));
    digest.install(context);
    Tomcat.addServlet(context, "probe", new HttpServlet() {
      @Override
      protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var auth = digest.authenticate(request);
        if (auth == null) response.getWriter().print("downstream");
        else response.getWriter().print(auth.getName() + "/" + auth.getDetails());
      }
    });
    context.addServletMappingDecoded("/", "probe");
    server.start();
    return server;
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
