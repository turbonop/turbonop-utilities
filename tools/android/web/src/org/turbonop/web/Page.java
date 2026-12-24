package org.turbonop.web;

import org.turbonop.shared.Shared;

/** A page of the web application (of no framework: only its layout counts). */
public class Page {
    /** Its text. */
    public String text(String visitor) {
        return Shared.greeting(visitor) + " (" + Shared.twice(visitor.length()) + ")";
    }
}
