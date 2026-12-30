package org.busystack.dav.management;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.Authentication;
import org.springframework.ui.Model;

/** Restores the application layout on a rejected account form. */
public interface AccountLayout {
  void layout(Authentication authentication, HttpServletRequest request, Model model);
}
