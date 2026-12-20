package com.jacksonlin.labs.appos;

import java.io.InputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.util.Locale;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;

/**
 * M5-10 (docs/12 §7.2, §7.3; docs/11 F-IMG-02): what Google's repository manifest
 * (sys-img2-5.xml, the descriptor's "manifest") says about our image, for the consent
 * page's license check and for "Google no longer provides this file". Pure Java (no
 * android.*): loader/app/jvmtest.sh tests it on the host JVM.
 *
 * The manifest is untrusted input: parsed with javax.xml.parsers.DocumentBuilder,
 * namespace-aware, elements matched by local name only (the manifest's prefixes vary);
 * a document with a DOCTYPE is refused (an Exception), external entities never resolved;
 * input past MAX_BYTES is refused.
 *
 * Shape (only what is read):
 *   <sdk-sys-img ...>
 *     <license id="android-sdk-license" type="text">…</license>
 *     <remotePackage path="system-images;android-34;default;arm64-v8a">
 *       <uses-license ref="android-sdk-license"/>
 *       <archives><archive><complete>
 *         <size>705115396</size>
 *         <checksum type="sha1">d9f2…</checksum>
 *         <url>arm64-v8a-34_r04.zip</url>
 *       </complete></archive></archives>
 *     </remotePackage>
 *   </sdk-sys-img>
 */
final class LicenseCheck {
    /** A manifest larger than this is not one (the real one is about 190 KB). */
    static final int MAX_BYTES = 4 << 20;

    static final class Result {
        /** A remotePackage has an archive whose <url> text (trimmed) equals fileName. */
        boolean found;
        /** That package's <uses-license ref>, null when it has none. */
        String license;
        /** That archive's <complete><size>, -1 when absent or not a number. */
        long size = -1;
        /** That archive's <complete><checksum type="sha1">, lowercase; null when absent. */
        String sha1;
        /** That package's path attribute, null when absent. */
        String path;
    }

    private LicenseCheck() {}

    /** The last path segment of url: what the manifest's <url> holds for it. */
    static String fileName(String url) {
        int end = url.length();
        int query = url.indexOf('?');
        int fragment = url.indexOf('#');
        if (query >= 0) end = Math.min(end, query);
        if (fragment >= 0) end = Math.min(end, fragment);
        String path = url.substring(0, end);
        return path.substring(path.lastIndexOf('/') + 1);
    }

    /** Reads at most MAX_BYTES + 1 of xml (more: Exception) and looks for fileName; the
     * first matching archive wins. Throws on malformed XML or a DOCTYPE. */
    static Result parse(InputStream xml, String fileName) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        while (bytes.size() <= MAX_BYTES) {
            int n = xml.read(buffer, 0, Math.min(buffer.length, MAX_BYTES + 1 - bytes.size()));
            if (n == -1) break;
            bytes.write(buffer, 0, n);
        }
        if (bytes.size() > MAX_BYTES) throw new SAXException("Manifest is too large");
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        feature(factory, "http://apache.org/xml/features/disallow-doctype-decl", true);
        feature(factory, "http://xml.org/sax/features/external-general-entities", false);
        feature(factory, "http://xml.org/sax/features/external-parameter-entities", false);
        feature(factory, "http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        factory.setExpandEntityReferences(false);
        try { factory.setXIncludeAware(false); } catch (UnsupportedOperationException ignored) { }
        DocumentBuilder builder = factory.newDocumentBuilder();
        builder.setEntityResolver(new org.xml.sax.EntityResolver() {
            @Override public org.xml.sax.InputSource resolveEntity(String publicId, String systemId)
                    throws SAXException {
                throw new SAXException("External entities are forbidden");
            }
        });
        builder.setErrorHandler(new org.xml.sax.helpers.DefaultHandler() {
            @Override public void error(org.xml.sax.SAXParseException e) throws SAXException { throw e; }
            @Override public void fatalError(org.xml.sax.SAXParseException e) throws SAXException { throw e; }
        });
        Document document = builder.parse(new ByteArrayInputStream(bytes.toByteArray()));
        if (document.getDoctype() != null) throw new SAXException("DOCTYPE is forbidden");
        NodeList elements = document.getElementsByTagName("*");
        for (int i = 0; i < elements.getLength(); i++) {
            Element pkg = (Element) elements.item(i);
            if (!named(pkg, "remotePackage")) continue;
            Element archives = child(pkg, "archives");
            if (archives == null) continue;
            for (Node archive = archives.getFirstChild(); archive != null; archive = archive.getNextSibling()) {
                if (!named(archive, "archive")) continue;
                Element complete = child(archive, "complete");
                if (complete == null) continue;
                Element url = child(complete, "url");
                if (url == null || !url.getTextContent().trim().equals(fileName)) continue;
                Result result = new Result();
                result.found = true;
                result.path = pkg.hasAttribute("path") ? pkg.getAttribute("path") : null;
                Element license = child(pkg, "uses-license");
                if (license != null && license.hasAttribute("ref")) result.license = license.getAttribute("ref");
                Element size = child(complete, "size");
                if (size != null) {
                    try { result.size = Long.parseLong(size.getTextContent().trim()); }
                    catch (NumberFormatException ignored) { }
                }
                for (Node checksum = complete.getFirstChild(); checksum != null; checksum = checksum.getNextSibling()) {
                    if (named(checksum, "checksum") && "sha1".equals(((Element) checksum).getAttribute("type"))) {
                        result.sha1 = checksum.getTextContent().trim().toLowerCase(Locale.ROOT);
                        break;
                    }
                }
                return result;
            }
        }
        return new Result();
    }

    private static void feature(DocumentBuilderFactory factory, String name, boolean value) {
        try { factory.setFeature(name, value); } catch (javax.xml.parsers.ParserConfigurationException ignored) { }
    }

    private static boolean named(Node node, String name) {
        if (node.getNodeType() != Node.ELEMENT_NODE) return false;
        String local = node.getLocalName();
        if (local == null) {
            local = node.getNodeName();
            local = local.substring(local.indexOf(':') + 1);
        }
        return name.equals(local);
    }

    private static Element child(Node parent, String name) {
        for (Node node = parent.getFirstChild(); node != null; node = node.getNextSibling())
            if (named(node, name)) return (Element) node;
        return null;
    }

}
