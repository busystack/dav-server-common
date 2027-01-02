package org.busystack.dav.config;

import static org.assertj.core.api.Assertions.*;

import java.net.URI;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class CanonicalOriginTest {
  private static final URI BASE = URI.create("https://dav.example.org/team");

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
