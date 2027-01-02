package org.busystack.dav.protocol;

import static org.busystack.dav.protocol.DavXml.*;

import java.util.*;
import java.util.function.Predicate;
import javax.xml.namespace.QName;
import org.w3c.dom.Element;

/** RFC 5689. Validate the entire ordered property list before a domain creates a collection. */
public record ExtendedMkcol(Map<QName,byte[]> values,Element failure) {
  public static ExtendedMkcol read(byte[] body, String mediaType, Set<QName> types,
      Predicate<QName> protectedName) {
    if (body.length==0 && types.equals(Set.of(d("collection"))))
      return new ExtendedMkcol(Map.of(),null);
    String media=mediaType==null?"":mediaType.split(";",2)[0].trim().toLowerCase(Locale.ROOT);
    if (!media.equals("application/xml")&&!media.equals("text/xml")) throw new DavException(415,null);
    var root=parse(body,mediaType);
    if(!is(root,DAV,"mkcol"))throw new DavException(415,null);
    if (!scalarText(root).isBlank()) throw new DavException(400,null);
    var properties=new LinkedHashMap<QName,byte[]>();
    var names=new LinkedHashSet<QName>();
    var errors=new LinkedHashMap<QName,QName>();
    int count=0;
    var sets=children(root,DAV,"set");
    if(sets.isEmpty())throw new DavException(400,null);
    for(var set:sets) {
      var wrapper=required(set,DAV,"prop");
      if (!scalarText(set).isBlank() || !scalarText(wrapper).isBlank())
        throw new DavException(400,null);
      var values=children(wrapper);
      if(values.isEmpty())throw new DavException(400,null);
      for(var property:values) {
        if(++count>256)throw new DavException(413,null);
        var key=name(property);
        names.add(key);
        if(key.equals(d("resourcetype"))) {
          var actual=children(property).stream().map(DavXml::name).toList();
          if(actual.size()!=types.size()||!types.equals(new HashSet<>(actual)))
            errors.put(key,d("valid-resourcetype"));
        } else if(protectedName.test(key)) errors.put(key,d("cannot-modify-protected-property"));
        else properties.put(key,propertyBytes(property));
      }
    }
    if(!names.contains(d("resourcetype"))&&types.size()>1) {
      names.add(d("resourcetype"));
      errors.put(d("resourcetype"),d("valid-resourcetype"));
    }
    if(errors.isEmpty())return new ExtendedMkcol(Collections.unmodifiableMap(properties),null);
    var response=add(document(),d("mkcol-response"));
    for(var key:names){
      var stat=add(response,d("propstat"));
      add(add(stat,d("prop")),key);
      var reason=errors.get(key);
      text(stat,d("status"),reason==null?"HTTP/1.1 424 Failed Dependency":"HTTP/1.1 403 Forbidden");
      if(reason!=null)add(add(stat,d("error")),reason);
    }
    return new ExtendedMkcol(Map.of(),response);
  }
}
