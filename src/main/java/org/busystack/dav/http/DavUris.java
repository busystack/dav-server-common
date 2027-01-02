package org.busystack.dav.http;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import org.busystack.dav.protocol.DavException;

/** One decoding pass, no form decoding. Each server checks names and size limits separately. */
public final class DavUris {
  private DavUris() {}

  public static String rawPath(String href, URI base) {
    final URI uri;
    try {
      uri = URI.create(href);
    } catch (IllegalArgumentException ex) {
      throw new DavException(400, null);
    }
    if (uri.getRawQuery() != null || uri.getRawFragment() != null || uri.getRawUserInfo() != null)
      throw new DavException(400, null);
    if (uri.isAbsolute()) {
      if (!base.getScheme().equalsIgnoreCase(uri.getScheme())
          || !base.getHost().equalsIgnoreCase(uri.getHost() == null ? "" : uri.getHost())
          || effectivePort(base) != effectivePort(uri)) throw new DavException(403, null);
    } else if (href.startsWith("//") || uri.getRawAuthority() != null) throw new DavException(400, null);
    if (uri.getRawPath() == null || !uri.getRawPath().startsWith("/"))
      throw new DavException(400, null);
    return uri.getRawPath();
  }

  public static String encode(String part) {
    StringBuilder result = new StringBuilder();
    for (byte b : part.getBytes(StandardCharsets.UTF_8)) {
      int value = b & 255;
      if (value >= 'a' && value <= 'z'
          || value >= 'A' && value <= 'Z'
          || value >= '0' && value <= '9'
          || value == '-'
          || value == '.'
          || value == '_'
          || value == '~') result.append((char) value);
      else
        result
            .append('%')
            .append(Character.toUpperCase(Character.forDigit(value >>> 4, 16)))
            .append(Character.toUpperCase(Character.forDigit(value & 15, 16)));
    }
    return result.toString();
  }

  public static String decode(String part) {
    var output = new ByteArrayOutputStream();
    for (int i = 0; i < part.length(); ) {
      char c = part.charAt(i);
      if (c == '%') {
        if (i + 2 >= part.length() || part.charAt(i + 1) > 127 || part.charAt(i + 2) > 127) throw new DavException(400, null);
        int high = Character.digit(part.charAt(i + 1), 16),
            low = Character.digit(part.charAt(i + 2), 16);
        if (high < 0 || low < 0) throw new DavException(400, null);
        output.write((high << 4) | low);
        i += 3;
      } else {
        int cp = part.codePointAt(i);
        if (cp >= 0xd800 && cp <= 0xdfff) throw new DavException(400, null);
        output.writeBytes(new String(Character.toChars(cp)).getBytes(StandardCharsets.UTF_8));
        i += Character.charCount(cp);
      }
    }
    try {
      String value =
          StandardCharsets.UTF_8
              .newDecoder()
              .onMalformedInput(CodingErrorAction.REPORT)
              .onUnmappableCharacter(CodingErrorAction.REPORT)
              .decode(ByteBuffer.wrap(output.toByteArray()))
              .toString();
      if (value.isEmpty()
          || value.equals(".")
          || value.equals("..")
          || value
              .codePoints()
              .anyMatch(
                  c ->
                      c == '/'
                          || c == ';'
                          || c == 0x2028
                          || c == 0x2029
                          || c == 0xFFFE
                          || c == 0xFFFF
                          || c == '\\'
                          || Character.isISOControl(c))) throw new DavException(400, null);
      return value;
    } catch (java.nio.charset.CharacterCodingException ex) {
      throw new DavException(400, null);
    }
  }

  private static int effectivePort(URI uri) {
    return uri.getPort() != -1
        ? uri.getPort()
        : "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
  }
}
