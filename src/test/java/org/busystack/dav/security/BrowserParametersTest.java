package org.busystack.dav.security;

import static org.assertj.core.api.Assertions.*;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class BrowserParametersTest {
  @Test void browserBindingsAreUnambiguousBeforeUse() throws Exception {
    for (String name : new String[]{"username","password","flow","destination","confirmed","code","state"}) {
      var request = new MockHttpServletRequest("POST", "/login");
      request.setParameter(name, "one", "two");
      var denied = new MockHttpServletResponse();
      var chain = new MockFilterChain();
      new BrowserParameters().doFilter(request, denied, chain);
      assertThat(denied.getStatus()).isEqualTo(400);
      assertThat(chain.getRequest()).isNull();
      request.setParameter(name, "one");
      new BrowserParameters().doFilter(request, new MockHttpServletResponse(), chain);
      assertThat(chain.getRequest()).isSameAs(request);
    }
  }

  @Test void authenticationOutcomesContainOnlyFixedValues() {
    var request = new MockHttpServletRequest();
    for (String scheme : new String[]{"Basic", "Digest", "Bearer", "other"}) {
      request.addHeader("Authorization", scheme + " private-credential");
      assertThat(AuthenticationResult.outcome(request,401).name()).isEqualTo(
          scheme.equals("other") ? "NONE" : scheme.toUpperCase(java.util.Locale.ROOT) + "_REJECTED");
      AuthenticationResult.credential(request,true).record(request);
      assertThat(AuthenticationResult.outcome(request,404).name()).isEqualTo(
          scheme.equals("other") ? "NONE" : scheme.toUpperCase(java.util.Locale.ROOT) + "_ACCEPTED");
      request.removeHeader("Authorization");
      request.removeAttribute(AuthenticationResult.class.getName());
    }
    AuthenticationResult.PROVIDER_REJECTED.record(request);
    assertThat(AuthenticationResult.outcome(request,302)).isEqualTo(AuthenticationResult.PROVIDER_REJECTED);
    AuthenticationResult.PROVIDER_ACCEPTED.record(request);
    assertThat(AuthenticationResult.outcome(request,302)).isEqualTo(AuthenticationResult.PROVIDER_ACCEPTED);
  }
}
