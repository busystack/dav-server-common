package org.busystack.dav.security.oidc;

import static org.assertj.core.api.Assertions.*;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.busystack.dav.config.DeploymentProperties;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class ProviderTransportTest {
  final HttpServer issuer = server(), other = server();
  final URI base = origin(issuer).resolve("/realm");
  final URI external = origin(other);
  final AtomicInteger requests = new AtomicInteger(), escapes = new AtomicInteger();
  final AtomicInteger code = new AtomicInteger(200);
  final AtomicReference<String> response = new AtomicReference<>();

  ProviderTransportTest() {
    response.set("""
        {"issuer":"%1$s","authorization_endpoint":"%1$s/auth","token_endpoint":"%1$s/token",
         "jwks_uri":"%1$s/jwks","userinfo_endpoint":"%1$s/info","response_types_supported":["code"],
         "subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]}
        """.formatted(base));
    other.createContext("/", exchange -> {
      escapes.incrementAndGet();
      exchange.sendResponseHeaders(204, -1);
      exchange.close();
    });
    issuer.createContext("/", exchange -> {
      requests.incrementAndGet();
      var bytes = response.get().getBytes(StandardCharsets.UTF_8);
      exchange.getResponseHeaders().set("Content-Type", "application/json");
      exchange.getResponseHeaders().set("Location", external.toString());
      exchange.sendResponseHeaders(code.get(), bytes.length);
      try (var out = exchange.getResponseBody()) { out.write(bytes); }
    });
    issuer.start();
    other.start();
  }

  static HttpServer server() {
    try { return HttpServer.create(new InetSocketAddress("127.0.0.1",0), 0); }
    catch (java.io.IOException ex) { throw new IllegalStateException(ex); }
  }
  static URI origin(HttpServer server) {
    return URI.create("http://127.0.0.1:" + server.getAddress().getPort());
  }
  @AfterEach void stop() {
    issuer.stop(0);
    other.stop(0);
    assertThat(escapes).hasValue(0);
  }

  @Test void redirectsAreNotFollowedAndRejectionCannotPopulateTheCache() {
    var repository = new ConfiguredOidcRegistrationRepository(
        new OidcProperties(true, base, "client", "fixture", List.of(), null),
        new DeploymentProperties(base,base,true));
    assertThat(repository.findByRegistrationId("unknown")).isNull();
    assertThat(requests).hasValue(0);
    for (int redirect : new int[]{301,302,303,307,308}) {
      code.set(redirect);
      assertThatThrownBy(() -> repository.findByRegistrationId("upstream"))
          .isInstanceOf(RuntimeException.class);
    }
    assertThat(requests).hasValue(5);
    code.set(200);
    var accepted = repository.findByRegistrationId("upstream");
    assertThat(accepted.getProviderDetails().getIssuerUri()).isEqualTo(base.toString());
    assertThat(repository.findByRegistrationId("upstream")).isSameAs(accepted);
    assertThat(requests).hasValue(6);
  }

  @Test void endpointsUserinfoFragmentsAndOversizeResponsesAreRejected() {
    var client = new ProviderTransport(base);
    String good = response.get();
    for (String field : new String[]{"auth", "token", "jwks", "info"}) {
      response.set(good.replace(base+"/"+field, external+"/"+field));
      assertThatThrownBy(client::metadata).isInstanceOf(IllegalArgumentException.class);
    }
    for (String bad : new String[] {base+"/info#tail", base.toString().replace("//","//name@"),
        base.toString().replace("http:", "https:"), "//127.0.0.1/info", "/info"}) {
      response.set(good.replace(base+"/info",bad));
      assertThatThrownBy(client::metadata).isInstanceOf(IllegalArgumentException.class);
    }
    response.set(good + " ".repeat(1024*1024));
    assertThatThrownBy(client::metadata).isInstanceOf(RuntimeException.class);
    code.set(302);
    assertThatThrownBy(() -> client.operations().getForObject(base, String.class))
        .isInstanceOf(RuntimeException.class);
    assertThatThrownBy(() -> client.operations().getForObject(external, String.class))
        .isInstanceOf(IllegalArgumentException.class);
    assertThat(requests).hasValue(11);
  }
}
