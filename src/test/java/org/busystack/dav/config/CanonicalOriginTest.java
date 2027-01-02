package org.busystack.dav.config;

import static org.assertj.core.api.Assertions.*;

import java.net.URI;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class CanonicalOriginTest {
  private static final URI BASE = URI.create("https://dav.example.org/team");

  @Test void responsePolicyIncludesEarlyErrorsAndNonBrowserSurfaces() throws Exception {
    for (String path : new String[]{"/login", "/oauth2/token", "/dav/resource", "/actuator/health"}) {
      var request = new MockHttpServletRequest("GET", path);
      request.setRemoteAddr("192.0.2.7");
      for (int status : new int[]{200, 400, 401, 403, 404, 500}) {
        if (status == 400) request.addHeader("X-BusyStack-Client-IP","ambiguous");
        var response = new MockHttpServletResponse();
        new CanonicalOriginFilter(BASE, "192.0.2.7").doFilter(request, response,
            (input, output) -> response.setStatus(status));
        assertThat(response.getStatus()).isEqualTo(status);
        assertThat(response.getHeader("Strict-Transport-Security")).contains("max-age=31536000");
        assertThat(response.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
        assertThat(response.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
        assertThat(response.getHeader("Content-Security-Policy")).contains(
            "default-src 'self'", "frame-ancestors 'none'", "object-src 'none'", "base-uri 'none'");
        assertThat(response.getHeader("Access-Control-Allow-Origin")).isNull();
        request.removeHeader("X-BusyStack-Client-IP");
      }
    }
  }

  @Test void firstErrorDispatchRetainsValveRejectedMethodButNoPathOrIdentity() throws Exception {
    var request = new MockHttpServletRequest("GET", "/team/error");
    request.setContextPath("/team");
    request.setDispatcherType(jakarta.servlet.DispatcherType.ERROR);
    request.setAttribute(jakarta.servlet.RequestDispatcher.ERROR_REQUEST_URI, "/team/dav/private-name");
    request.setAttribute(jakarta.servlet.RequestDispatcher.ERROR_METHOD, "PROPFIND");
    var problems = new OperationalProblems();
    var response = new MockHttpServletResponse();
    var logger = new RequestDiagnosticsFilter(problems);
    new CanonicalOriginFilter(BASE).doFilter(request, response,
        (r,s) -> logger.doFilter(r,s,(inner,out) -> response.setStatus(503)));
    assertThat(response.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
    assertThat(problems.recent()).singleElement().satisfies(event -> {
      assertThat(event.surface()).isEqualTo("dav");
      assertThat(event.method()).isEqualTo("PROPFIND");
      assertThat(event.toString()).doesNotContain("private-name");
    });
  }

  @Test void onlyPinnedEdgeCanSupplyAnAddressAndNeverTheOrigin() throws Exception {
    for (String edge : new String[]{null, "192.0.2.7", "192.0.2.8"}) {
      var request = new MockHttpServletRequest("POST", "/login");
      request.setRemoteAddr("192.0.2.7");
      request.addHeader("X-BusyStack-Client-IP","203.0.113.51");
      request.addHeader("Forwarded","for=192.0.2.4;host=forged.example.org");
      request.addHeader("X-Forwarded-For","192.0.2.4");
      new CanonicalOriginFilter(BASE, edge).doFilter(request, new MockHttpServletResponse(), (input,output) -> {
        var accepted = (jakarta.servlet.http.HttpServletRequest) input;
        assertThat(accepted.getRemoteAddr()).isEqualTo("192.0.2.7".equals(edge) ? "203.0.113.51" : "192.0.2.7");
        assertThat(accepted.getHeader("X-BusyStack-Client-IP")).isNull();
        assertThat(accepted.getHeader("Forwarded")).isNull();
        assertThat(accepted.getHeader("X-Forwarded-For")).isNull();
        assertThat(accepted.getServerName()).isEqualTo("dav.example.org");
      });
    }
  }

  @Test void edgeRejectsDuplicateOrNonliteralClientWithoutDns() throws Exception {
    assertThatIllegalArgumentException().isThrownBy(() -> new CanonicalOriginFilter(BASE, "edge.invalid"));
    for (String address : new String[]{"client.invalid", "192.0.2.5,192.0.2.6", "duplicate"}) {
      var request = new MockHttpServletRequest();
      request.setRemoteAddr("::1");
      if (address.equals("duplicate")) {
        request.addHeader("X-BusyStack-Client-IP","::2");
        request.addHeader("X-BusyStack-Client-IP","::3");
      } else request.addHeader("X-BusyStack-Client-IP",address);
      var response = new MockHttpServletResponse();
      new CanonicalOriginFilter(BASE,"::1").doFilter(request,response,(in,out) -> fail("admitted ambiguous address"));
      assertThat(response.getStatus()).isEqualTo(400);
    }
  }
}
