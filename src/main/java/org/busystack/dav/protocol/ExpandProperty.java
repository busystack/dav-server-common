package org.busystack.dav.protocol;

import static org.busystack.dav.protocol.DavXml.*;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.xml.namespace.QName;
import org.w3c.dom.Element;

/** RFC 3253 §3.8. The resolver uses the same authorized, local resource tree as PROPFIND. */
public final class ExpandProperty {
  @FunctionalInterface
  public interface Resolver {
    /** Append one response to the supplied parent, or reject before emitting anything. */
    void describe(Element parent, String href, Element selection);
  }

  private record Fields(Element selection, Map<QName, Fields> nested) {}
  private final Fields fields;
  private int work;

  public ExpandProperty(Element report) {
    if (!is(report, DAV, "expand-property")) throw new DavException(400, null);
    fields = fields(report, 0);
  }

  public static int depth(List<String> headers) {
    if (headers.isEmpty()) return 0;
    if (headers.size() != 1) throw new DavException(400, null);
    return switch (headers.getFirst()) {
      case "0" -> 0;
      case "1" -> 1;
      case "infinity" -> Integer.MAX_VALUE;
      default -> throw new DavException(400, null);
    };
  }

  private static Fields fields(Element input, int depth) {
    if (depth > 16) throw limit();
    var selection = add(document(), d("propfind"));
    var prop = add(selection, d("prop"));
    Map<QName, Fields> nested = new LinkedHashMap<>();
    for (Element element : children(input)) {
      if (!is(element, DAV, "property")) continue;
      String local = element.getAttribute("name");
      String ns = element.hasAttribute("namespace") ? element.getAttribute("namespace") : DAV;
      if (local.isBlank() || local.indexOf(':') >= 0 || local.length() > 255 || ns.length() > 1024
          || ns.equals(javax.xml.XMLConstants.XMLNS_ATTRIBUTE_NS_URI)
          || ns.equals(javax.xml.XMLConstants.XML_NS_URI)) throw new DavException(400, null);
      QName key = new QName(ns, local);
      if (nested.containsKey(key)) throw new DavException(400, null);
      try {
        add(prop, key);
      } catch (org.w3c.dom.DOMException invalid) {
        throw new DavException(400, null);
      }
      nested.put(key, children(element, DAV, "property").isEmpty() ? null : fields(element, depth + 1));
    }
    return new Fields(selection, nested);
  }

  public Element selection() { return fields.selection; }

  public void expand(Element multi, Resolver resolver) {
    for (var response : children(multi, DAV, "response")) expand(response, fields, resolver);
  }

  private void expand(Element response, Fields requested, Resolver resolver) {
    if (++work > 10000) throw limit();
    for (var stat : children(response, DAV, "propstat")) {
      if (!scalarText(required(stat, DAV, "status")).startsWith("HTTP/1.1 200 ")) continue;
      for (var value : children(required(stat, DAV, "prop"))) {
        var next = requested.nested.get(name(value));
        if (next != null) replace(value, next, resolver);
      }
    }
  }

  private void replace(Element property, Fields next, Resolver resolver) {
    // Snapshot the children before substituting responses, including hrefs inside structured values.
    for (Element child : children(property)) {
      if (!is(child, DAV, "href")) {
        replace(child, next, resolver);
        continue;
      }
      if (work >= 10000) throw limit();
      String href = scalarText(child);
      var holder = property.getOwnerDocument().createElement("holder");
      try {
        resolver.describe(holder, href, next.selection);
      } catch (DavException failure) {
        if (!List.of(400, 403, 404, 409, 414).contains(failure.status())) throw failure;
        holder.setTextContent("");
        Element missing = add(holder, d("response"));
        text(missing, d("href"), href);
        text(missing, d("status"), failure.status() == 403 ? "HTTP/1.1 403 Forbidden" : "HTTP/1.1 404 Not Found");
      }
      var result = required(holder, DAV, "response");
      property.replaceChild(result, child);
      expand(result, next, resolver);
    }
  }

  private static DavException limit() {
    return new DavException(507, d("number-of-matches-within-limits"));
  }
}
