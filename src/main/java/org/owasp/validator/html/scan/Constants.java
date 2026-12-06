/*
 * Copyright (c) 2007-2011, Arshan Dabirsiaghi, Jason Li
 * 
 * All rights reserved.
 * 
 * Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:
 * 
 * Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
 * Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
 * Neither the name of OWASP nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
 * PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
package org.owasp.validator.html.scan;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.owasp.validator.html.Policy;
import org.owasp.validator.html.model.Attribute;
import org.owasp.validator.html.model.Tag;

public class Constants {

    public static final String DEFAULT_ENCODING_ALGORITHM = "UTF-8";
    public static final Tag BASIC_PARAM_TAG_RULE;
    public static List<String> defaultAllowedEmptyTags;
    public static List<String> defaultRequiresClosingTags;
    
    private static final String[] allowedEmptyTags = {
         "br", "hr", "a", "img", "link", "iframe", "script", "object", "applet",
         "frame", "base", "param", "meta", "input", "textarea", "embed",
         "basefont", "col"
        };
    
    private static final String[] requiresClosingTags = {
    	"iframe", "script", "link"
    };

    /*
     * Elements whose content browsers parse as raw text, so markup such as a
     * comment nested inside them in the parsed tree is not read back as such
     * from the serialized output.
     */
    private static final String[] rawTextTags = {
        "iframe", "noembed", "noframes", "noscript", "plaintext", "script",
        "style", "textarea", "title", "xmp"
    };

    public static final Set<String> rawTextTagNames =
            Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(rawTextTags)));

    /*
     * Browsers end a comment at "--!>" as well as at "-->", and read "<!-->"
     * and "<!--->" as complete empty comments, while the parser only ends a
     * comment at "-->". Whatever follows one of those endings in a preserved
     * comment would be read back by the browser as markup (mutation XSS).
     */
    private static final Pattern browserCommentEnd = Pattern.compile("^-?>|--!?>");

    /**
     * Cuts the text of a comment that is going to be preserved at the point
     * where a browser would end the comment, so nothing after it is emitted.
     *
     * @param comment The text of the comment, without its delimiters.
     * @return The part of the text a browser reads as the comment's content.
     */
    static String truncateAtBrowserCommentEnd(String comment) {
        Matcher matcher = browserCommentEnd.matcher(comment);
        return matcher.find() ? comment.substring(0, matcher.start()) : comment;
    }

    static {
        Attribute paramNameAttr = new Attribute("name", Arrays.asList(Policy.ANYTHING_REGEXP), Collections.<String>emptyList(), null, null );
        Attribute paramValueAttr = new Attribute("value", Arrays.asList(Policy.ANYTHING_REGEXP), Collections.<String>emptyList(), null, null );

        Map<String, Attribute> attrs = new HashMap<String, Attribute>();
        attrs.put(paramNameAttr.getName().toLowerCase(), paramNameAttr);
        attrs.put(paramValueAttr.getName().toLowerCase(), paramValueAttr);
        BASIC_PARAM_TAG_RULE = new Tag("param", attrs, Policy.ACTION_VALIDATE);

        defaultAllowedEmptyTags = new ArrayList<String>();
        defaultAllowedEmptyTags.addAll(Arrays.asList(allowedEmptyTags));
        
        defaultRequiresClosingTags = new ArrayList<String>();
        defaultRequiresClosingTags.addAll(Arrays.asList(requiresClosingTags));
    }
    
    public static final String DEFAULT_LOCALE_LANG = "en";
    public static final String DEFAULT_LOCALE_LOC = "US";
    
    public static final String big5CharsToEncode = "<>\"'&";
    public static final Set<Integer> big5CharsToEncodeSet = new HashSet<Integer>(){
        {
            for (int i = 0; i <big5CharsToEncode.length(); i++){
                add((int) big5CharsToEncode.charAt(i));
            }
        }
    };

}
