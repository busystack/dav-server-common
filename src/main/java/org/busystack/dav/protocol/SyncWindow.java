package org.busystack.dav.protocol;

import static org.busystack.dav.protocol.DavXml.*;
import java.util.List;
import org.w3c.dom.Element;

/**
 * Bounds fixed by the first page. Callers allocate revisions under their collection
 * lock, persist the last emitted key and reauthorize every continuation.
 */
public record SyncWindow(long after, long through, boolean initial, String lastKey) {
  public SyncWindow {
    if (after < 0 || through < after || initial && after != 0 || lastKey == null)
      throw new IllegalArgumentException("Invalid synchronization window");
  }

  public SyncWindow next(String emitted) {
    if (emitted == null || emitted.isEmpty() || emitted.equals(lastKey))
      throw new IllegalArgumentException("A continuation must advance");
    return new SyncWindow(after, through, initial, emitted);
  }

  /** RFC 6578 §6.1. Check known commands in order before interpreting domain-specific levels. */
  public static void validate(Element report) {
    if (!is(report, DAV, "sync-collection") || !scalarText(report).isBlank())
      throw new DavException(400, null);
    var fields = children(report, DAV, "sync-token", "sync-level", "limit", "prop");
    if (fields.size() < 3 || fields.size() > 4
        || !is(fields.getFirst(), DAV, "sync-token")
        || !is(fields.get(1), DAV, "sync-level")
        || fields.size() == 4 && !is(fields.get(2), DAV, "limit")
        || !is(fields.getLast(), DAV, "prop") || !scalarText(fields.getLast()).isBlank())
      throw new DavException(400, null);
    if (fields.size() == 4 && (!scalarText(fields.get(2)).isBlank()
        || children(fields.get(2), DAV, "nresults").size() != 1))
      throw new DavException(400, null);
  }

  public static int limit(Element report, int maximum) {
    if (maximum < 1 || maximum == Integer.MAX_VALUE)
      throw new IllegalArgumentException("Invalid synchronization capacity");
    List<Element> limits = children(report, DAV, "limit");
    if (limits.isEmpty()) return maximum;
    if (limits.size() != 1) throw new DavException(400, null);
    var element = limits.getFirst();
    var counts = children(element, DAV, "nresults");
    if (counts.size() != 1 || !scalarText(element).isBlank()) throw new DavException(400, null);
    String value = scalarText(counts.getFirst()).trim();
    if (value.isEmpty()) throw new DavException(400, null);
    long count = 0;
    for (int i = 0; i < value.length(); i++) {
      char digit = value.charAt(i);
      if (digit < '0' || digit > '9') throw new DavException(400, null);
      count = Math.min(maximum, count * 10 + digit - '0');
    }
    if (count == 0) throw new DavException(400, null);
    return (int) count;
  }

  public static void finish(Element root, String href, String token, boolean partial) {
    if (partial) {
      var response = add(root, d("response"));
      text(response, d("href"), href);
      text(response, d("status"), "HTTP/1.1 507 Insufficient Storage");
      add(add(response, d("error")), d("number-of-matches-within-limits"));
    }
    text(root, d("sync-token"), token);
  }
}
