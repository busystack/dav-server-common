package org.busystack.dav.http;

import jakarta.servlet.http.HttpServletRequest;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.Set;
import org.busystack.dav.protocol.DavException;

/** RFC 9110 validators; mutation conditions are evaluated again under the storage lock. */
public final class HttpConditions {
  private HttpConditions() {}

  public static WriteCondition write(HttpServletRequest request) {
    String match = header(request, "If-Match", ","), none = header(request, "If-None-Match", ",");
    boolean create = none != null && none.trim().equals("*"),
        exists = match != null && match.trim().equals("*");
    Set<String>
        matches = new LinkedHashSet<>(match == null || exists ? Set.of() : tags(match, false)),
        excludes = new LinkedHashSet<>(none == null || create ? Set.of() : tags(none, true));
    // The controller evaluates the complete DAV If expression under one snapshot/global
    // mutation lock. Refining it with only this resource's ETag would discard sync state tokens.
    return new WriteCondition(
        create,
        exists || match != null,
        matches,
        excludes,
        match == null ? HttpDateValues.parse(request, "If-Unmodified-Since") : null);
  }

  public static boolean notModified(HttpServletRequest request, String etag) {
    return notModified(request, etag, null);
  }

  public static boolean notModified(
      HttpServletRequest request, String etag, Instant modifiedAt) {
    String match = header(request, "If-Match", ",");
    if (match != null && !match.trim().equals("*")) {
      Set<String> accepted = tags(match, false);
      if (etag == null || etag.startsWith("W/") || !accepted.contains(etag)) throw new DavException(412, null);
    }
    if (match == null) {
      Instant unmodified = HttpDateValues.parse(request, "If-Unmodified-Since");
      if (unmodified != null && modifiedAt != null && modifiedAt.isAfter(unmodified))
        throw new DavException(412, null);
    }
    String none = header(request, "If-None-Match", ",");
    if (none != null) {
      if (none.trim().equals("*")) return true;
      Set<String> excluded = tags(none, true);
      return etag != null && excluded.contains(etag.startsWith("W/") ? etag.substring(2) : etag);
    }
    Instant modified = HttpDateValues.parse(request, "If-Modified-Since");
    return modified != null && modifiedAt != null && !modifiedAt.isAfter(modified);
  }

  private static String header(HttpServletRequest request, String name, String separator) {
    var values = java.util.Collections.list(request.getHeaders(name));
    return values.isEmpty() ? null : String.join(separator, values);
  }

  private static Set<String> tags(String header, boolean weak) {
    if (header.length() > 8192) throw new DavException(400, null);
    Set<String> result = new LinkedHashSet<>();
    int i = 0, empty = 0;
    while (i < header.length()) {
      while (i < header.length() && (header.charAt(i) == ' ' || header.charAt(i) == '\t')) i++;
      // RFC 9110 §5.6.1.2: tolerate a bounded number of empty list members.
      if (i == header.length()) break;
      if (header.charAt(i) == ',') {
        if (++empty > 100) throw new DavException(400, null);
        i++;
        continue;
      }
      boolean isWeak = header.startsWith("W/", i);
      if (isWeak) i += 2;
      if (i >= header.length() || header.charAt(i) != '"') throw new DavException(400, null);
      int start = i++;
      while (i < header.length() && header.charAt(i) != '"') {
        char c = header.charAt(i++);
        if (c < 0x21 || c == 0x7f) throw new DavException(400, null);
      }
      if (i >= header.length()) throw new DavException(400, null);
      i++;
      result.add(header.substring(isWeak && !weak ? start - 2 : start, i));
      while (i < header.length() && (header.charAt(i) == ' ' || header.charAt(i) == '\t')) i++;
      if (i < header.length()) {
        if (header.charAt(i++) != ',') throw new DavException(400, null);
      }
    }
    if (result.isEmpty()) throw new DavException(400, null);
    return Set.copyOf(result);
  }
}
