package org.busystack.dav.protocol;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/** DAV If lists are Boolean conditions, not a comma-separated HTTP entity-tag field. */
public final class DavIf {
  /** Current representation and all applicable opaque tokens, resolved under the caller's lock. */
  public record ResourceState(String etag, java.util.Set<String> tokens) {
    public static final ResourceState ABSENT = new ResourceState(null, java.util.Set.of());

    public ResourceState {
      tokens = java.util.Set.copyOf(tokens);
    }

    public static ResourceState of(String etag, String syncToken) {
      return new ResourceState(etag,
          syncToken == null ? java.util.Set.of() : java.util.Set.of(syncToken));
    }
  }

  record Test(boolean negate, String etag, String stateToken) {
    boolean matches(ResourceState existing) {
      String current = existing.etag();
      if (current != null && current.startsWith("W/")) current = current.substring(2);
      boolean value = etag != null ? etag.equals(current) : existing.tokens().contains(stateToken);
      return negate ? !value : value;
    }
  }

  private final Map<List<String>, List<List<Test>>> groups;
  private final List<String> request;

  private DavIf(Map<List<String>, List<List<Test>>> groups, List<String> request) {
    Map<List<String>, List<List<Test>>> copy = new LinkedHashMap<>();
    groups.forEach((key, value) -> copy.put(List.copyOf(key), List.copyOf(value)));
    this.groups = java.util.Collections.unmodifiableMap(copy);
    this.request = request;
  }

  public static DavIf parse(String input, String requestUri, Function<String, List<String>> paths) {
    if (input.length() > 8192) throw new DavException(400, null);
    var parser = new Parser(input, requestUri, paths);
    return parser.parse();
  }

  public boolean matches(String existing) {
    return !groups.containsKey(request)
        || matches(groups.get(request), ResourceState.of(existing, null));
  }

  /** Explicit conjunction for callers requiring every resource. Not the HTTP field result. */
  public boolean matchesAll(Function<List<String>, String> etags) {
    return groups.entrySet().stream().allMatch(group ->
        matches(group.getValue(), ResourceState.of(etags.apply(group.getKey()), null)));
  }

  /** RFC 4918 §10.4.3: a single successful list suffices, even across resource tags. */
  public boolean matchesStates(Function<List<String>, ResourceState> resources) {
    return groups.entrySet().stream()
        .anyMatch(group -> matches(group.getValue(), resources.apply(group.getKey())));
  }

  /** RFC 4918 §10.4.1 includes tokens even when they occur in a negated condition. */
  public java.util.Set<String> submittedTokens() {
    var result = new java.util.LinkedHashSet<String>();
    for (var lists : groups.values())
      for (var list : lists)
        for (var test : list) if (test.stateToken() != null) result.add(test.stateToken());
    return java.util.Set.copyOf(result);
  }

  private static boolean matches(List<List<Test>> lists, ResourceState existing) {
    return lists.stream().anyMatch(list -> list.stream().allMatch(test -> test.matches(existing)));
  }

  private static final class Parser {
    final String input, request;
    final Function<String, List<String>> paths;
    int position;
    boolean tagged, untagged;
    int tokens;
    final Map<List<String>, List<List<Test>>> groups = new LinkedHashMap<>();

    Parser(String input, String request, Function<String, List<String>> paths) {
      this.input = input;
      this.request = request;
      this.paths = paths;
    }

    DavIf parse() {
      whitespace();
      List<String> target = paths.apply(request);
      while (position < input.length()) {
        if (input.charAt(position) == '<') {
          if (untagged) bad();
          tagged = true;
          String href = angle(true);
          target = paths.apply(href);
          whitespace();
          if (position == input.length() || input.charAt(position) != '(') bad();
        } else if (!tagged) untagged = true;
        while (position < input.length() && input.charAt(position) == '(') {
          groups.computeIfAbsent(target, ignored -> new ArrayList<>()).add(list());
          whitespace();
        }
        if (position < input.length() && input.charAt(position) != '<') bad();
      }
      if (groups.isEmpty()) bad();
      return new DavIf(groups, paths.apply(request));
    }

    List<Test> list() {
      position++;
      whitespace();
      List<Test> list = new ArrayList<>();
      while (position < input.length() && input.charAt(position) != ')') {
        if (++tokens > 100) bad();
        boolean negate = false;
        if (input.regionMatches(true, position, "Not", 0, 3)) {
          position += 3;
          whitespace();
          negate = true;
        }
        String etag = null, stateToken = null;
        if (position < input.length() && input.charAt(position) == '<') stateToken = angle(false);
        else if (position < input.length() && input.charAt(position) == '[') {
          position++;
          if (input.startsWith("W/", position)) position += 2;
          if (position >= input.length() || input.charAt(position) != '"') bad();
          int start = position++;
          while (position < input.length() && input.charAt(position) != '"') {
            if (input.charAt(position) < 0x21 || input.charAt(position) == 0x7f) bad();
            position++;
          }
          if (position >= input.length()) bad();
          position++;
          etag = input.substring(start, position);
          if (position >= input.length() || input.charAt(position++) != ']') bad();
        } else bad();
        list.add(new Test(negate, etag, stateToken));
        whitespace();
      }
      if (list.isEmpty() || position >= input.length() || input.charAt(position++) != ')') bad();
      return List.copyOf(list);
    }

    String angle(boolean resourceTag) {
      if (input.charAt(position++) != '<') bad();
      int start = position;
      while (position < input.length() && input.charAt(position) != '>') {
        if (Character.isWhitespace(input.charAt(position))) bad();
        position++;
      }
      if (position >= input.length() || start == position) bad();
      String result = input.substring(start, position++);
      try {
        var uri = java.net.URI.create(result);
        if (uri.getRawFragment() != null || (!uri.isAbsolute()
            && !(resourceTag && result.startsWith("/") && !result.startsWith("//")))) bad();
      } catch (IllegalArgumentException ex) {
        bad();
      }
      return result;
    }

    void whitespace() {
      while (position < input.length()
          && (input.charAt(position) == ' ' || input.charAt(position) == '\t')) position++;
    }

    void bad() {
      throw new DavException(400, null);
    }
  }
}
