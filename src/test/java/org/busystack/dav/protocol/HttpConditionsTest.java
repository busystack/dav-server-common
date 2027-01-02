package org.busystack.dav.protocol;

import static org.assertj.core.api.Assertions.*;

import java.net.URI;
import org.busystack.dav.http.*;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

class HttpConditionsTest {
  final java.util.function.Function<String, java.util.List<String>> paths =
      href -> java.util.List.of(DavUris.rawPath(href, URI.create("https://calendar.example")).split("/"));

  @Test
  void lockAndSyncStateAreIndependentAndSubmittedTokensIncludeNegatedLists() {
    var condition = DavIf.parse("(<urn:lock:1> <urn:sync:2> Not <urn:lock:3>)", "/dav", paths);
    assertThat(condition.submittedTokens()).containsExactlyInAnyOrder("urn:lock:3", "urn:sync:2", "urn:lock:1");
    assertThat(condition.matchesStates(parts -> new DavIf.ResourceState(
        null, java.util.Set.of("urn:sync:2", "urn:lock:1")))).isTrue();
    assertThat(condition.matchesStates(parts -> DavIf.ResourceState.of(null, "urn:lock:1"))).isFalse();
  }

  @Test
  void segmentsDecodeOnceAndOriginsAreCanonical() {
    String name = "☎+%2F.txt";
    assertThat(DavUris.decode(DavUris.encode(name))).isEqualTo(name);
    for (String bad : java.util.List.of("%2e%2e", "%2f", "%C0%80", "%00", "", "\\"))
      assertThatThrownBy(() -> DavUris.decode(bad)).isInstanceOf(DavException.class);
    for (String bad : java.util.List.of("https://elsewhere/dav", "//elsewhere/dav",
        "https://calendar.example:9443/dav", "/dav?abc", "/dav#abc"))
      assertThatThrownBy(() -> paths.apply(bad)).isInstanceOf(DavException.class);
  }

  private MockHttpServletRequest request(String name, String value) {
    var request = new MockHttpServletRequest();
    request.setRequestURI("/team/dav/calendars/user/events/item.ics");
    request.addHeader(name, value);
    return request;
  }

  @Test
  void strongIfMatchAndWeakIfNoneMatchUseDifferentComparisonFunctions() {
    assertThatThrownBy(
            () -> HttpConditions.write(request("If-Match", "W/\"a\"")).check("\"a\""))
        .isInstanceOf(DavException.class);
    assertThatThrownBy(
            () ->
                HttpConditions.write(request("If-None-Match", "W/\"a\", \"b\""))
                    .check("\"a\""))
        .isInstanceOf(DavException.class);
    HttpConditions.write(request("If-Match", "\"b\", \"a\"")).check("\"a\"");
    var multiple = request("If-Match", "\"a\"");
    multiple.addHeader("If-Match", "\"b\"");
    HttpConditions.write(multiple).check("\"b\"");
  }

  @Test
  void davBooleanListsDistinguishStateTokensFromEtags() {
    String target = "/team/dav/calendars/user/events/item.ics";
    var disjunction = DavIf.parse("([\"a\"] Not [\"b\"]) ([\"c\"])", target, paths);
    assertThat(disjunction.matches("\"a\"")).isTrue();
    assertThat(disjunction.matches("\"c\"")).isTrue();
    assertThat(disjunction.matches("\"b\"")).isFalse();
    var complement = DavIf.parse("(Not [\"a\"]) ([\"b\"])", target, paths);
    assertThat(complement.matches("\"c\"")).isTrue();
    assertThat(complement.matches("\"a\"")).isFalse();
    var state =
        DavIf.parse(
            "(<urn:busystack:sync:current>) (Not <urn:uuid:unknown-lock> [\"a\"])", target, paths);
    assertThat(
            state.matchesStates(
                parts -> DavIf.ResourceState.of(null, "urn:busystack:sync:current")))
        .isTrue();
    assertThat(state.matchesStates(parts -> DavIf.ResourceState.of("\"a\"", null))).isTrue();
    assertThat(state.matchesStates(parts -> DavIf.ResourceState.ABSENT)).isFalse();
    assertThat(
            DavIf.parse("(Not <urn:uuid:unknown-lock>)", target, paths)
                .matchesStates(parts -> DavIf.ResourceState.ABSENT))
        .isTrue();
  }

  @Test
  void taggedResourceConditionsAreGroupedAndAllResourcesMustMatch() {
    var tagged =
        DavIf.parse(
            "<https://calendar.example/team/dav/calendars/user/events/other.ics> ([\"a\"]) <https://calendar.example/team/dav/calendars/user/events/item.ics> ([\"b\"])",
            "/team/dav/calendars/user/events/item.ics",
            paths);
    assertThat(tagged.matchesAll(parts -> parts.getLast().equals("other.ics") ? "\"a\"" : "\"b\""))
        .isTrue();
    assertThat(tagged.matchesAll(parts -> "\"a\"")).isFalse();
    for (String malformed :
        new String[] {
          "()", "([\"a\"]", "Not [\"a\"]", "(garbage)", "([\"a\"]) trailing", "([\"a\"]) <urn:bad>"
        })
      assertThatThrownBy(
              () -> DavIf.parse(malformed, "/team/dav/calendars/user/events/item.ics", paths))
          .isInstanceOf(DavException.class);
  }

  @Test
  void entityTagConditionsTakePrecedenceOverTheirDateAlternatives() {
    var modified = java.time.Instant.parse("2020-01-01T12:00:00Z");
    var match = request("If-Match", "\"current\"");
    match.addHeader("If-Unmodified-Since", HttpDateValues.format(modified.minusSeconds(1)));
    assertThat(HttpConditions.notModified(match, "\"current\"", modified)).isFalse();
    assertThat(HttpConditions.write(match).unmodifiedSince()).isNull();
    var none = request("If-None-Match", "\"different\"");
    none.addHeader("If-Modified-Since", HttpDateValues.format(modified.plusSeconds(1)));
    assertThat(HttpConditions.notModified(none, "\"current\"", modified)).isFalse();
  }

  @Test
  void unmodifiedPreconditionsPrecedeCacheValidationAndDatelessNodesIgnoreDates() {
    var modified = java.time.Instant.parse("2020-01-01T12:00:00Z");
    var stale = request("If-Unmodified-Since", HttpDateValues.format(modified.minusSeconds(1)));
    stale.addHeader("If-None-Match", "*");
    assertThatThrownBy(() -> HttpConditions.notModified(stale, "\"current\"", modified))
        .isInstanceOf(DavException.class)
        .extracting("status")
        .isEqualTo(412);
    assertThat(
            HttpConditions.notModified(
                request("If-Modified-Since", HttpDateValues.format(modified)),
                "\"current\"",
                modified))
        .isTrue();
    var dates = request("If-Unmodified-Since", HttpDateValues.format(modified.minusSeconds(1)));
    dates.addHeader("If-Modified-Since", HttpDateValues.format(modified.plusSeconds(1)));
    assertThat(HttpConditions.notModified(dates, null, null)).isFalse();
  }

  @Test
  void oneTrueTaggedListSatisfiesTheHeaderWithoutLosingSubmittedTokens() {
    var condition = DavIf.parse("</a> ([\"a\"]) </b> (<urn:lock:b>)", "/a", paths);
    assertThat(condition.matchesStates(p -> DavIf.ResourceState.of("W/\"a\"", null))).isTrue();
    assertThat(condition.matchesStates(p -> DavIf.ResourceState.of(null,
        p.getLast().equals("b") ? "urn:lock:b" : null))).isTrue();
    assertThat(condition.matchesStates(p -> DavIf.ResourceState.ABSENT)).isFalse();
    assertThat(condition.submittedTokens()).containsExactly("urn:lock:b");
    assertThat(DavIf.parse("(NOT<urn:lock:a>)", "/a", paths).matches(null)).isTrue();
    for (String bad : java.util.List.of("(</path>)", "(<urn:token#fragment>)", "(Not)", "(not<> )"))
      assertThatThrownBy(() -> DavIf.parse(bad, "/a", paths)).isInstanceOf(DavException.class);
  }

  @Test
  void weakComparisonsAreSymmetricAndThereIsNoSyntheticMatchingTag() {
    var weak = request("If-None-Match", ", \"a\", ,");
    assertThat(HttpConditions.notModified(weak, "W/\"a\"")).isTrue();
    assertThatThrownBy(() -> HttpConditions.write(weak).check("W/\"a\""))
        .isInstanceOf(DavException.class).extracting("status").isEqualTo(412);
    var strong = request("If-Match", "W/\"a\"");
    for (String value : java.util.List.of("\"a\"", "W/\"a\"", "\"busystack-impossible-weak-validator\"")) {
      assertThatThrownBy(() -> HttpConditions.notModified(strong, value))
          .isInstanceOf(DavException.class).extracting("status").isEqualTo(412);
      assertThatThrownBy(() -> HttpConditions.write(strong).check(value))
          .isInstanceOf(DavException.class).extracting("status").isEqualTo(412);
    }
    HttpConditions.write(request("If-Match", ", W/\"a\", , \"b,c\",")).check("\"b,c\"");
    for (String bad : java.util.List.of(", ".repeat(101) + "\"a\"", "\"a\" \"b\""))
      assertThatThrownBy(() -> HttpConditions.write(request("If-Match", bad)))
          .isInstanceOf(DavException.class).extracting("status").isEqualTo(400);
  }

  @Test
  void emptyValidatorListsAreNotWildcardConditions() {
    for (String value : java.util.List.of("", "  ", ", , ")) {
      var match = request("If-Match", value);
      var condition = HttpConditions.write(match);
      assertThatThrownBy(() -> condition.check("\"a\""))
          .isInstanceOf(DavException.class).extracting("status").isEqualTo(412);
      assertThatThrownBy(() -> condition.check(null))
          .isInstanceOf(DavException.class).extracting("status").isEqualTo(412);
      assertThatThrownBy(() -> HttpConditions.notModified(match, "\"a\""))
          .isInstanceOf(DavException.class).extracting("status").isEqualTo(412);
      var none = request("If-None-Match", value);
      var date = java.time.Instant.parse("2026-01-02T03:04:05Z");
      none.addHeader("If-Modified-Since", HttpDateValues.format(date));
      assertThat(HttpConditions.notModified(none, "\"a\"", date)).isFalse();
      HttpConditions.write(none).check("\"a\"");
    }
  }

  @Test
  void pathParsingDoesNotNormalizeEmptyAuthoritiesOrLossyEscapes() {
    assertThatThrownBy(() -> paths.apply("///dav/name")).isInstanceOf(DavException.class);
    for (String bad : java.util.List.of("%４１", "%4１", "\ud800", "\udcff"))
      assertThatThrownBy(() -> DavUris.decode(bad)).isInstanceOf(DavException.class);
  }
}
