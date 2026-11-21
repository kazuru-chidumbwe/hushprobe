// JSSE client driver (run with the single-file source launcher: java TlsDriver.java ...).
// Arms: https (endpoint identification "HTTPS"), socket (SSLSocket with the factory defaults).
// JSSE exposes no verification result after a completed handshake, so no field is counted.
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.util.List;
import javax.net.ssl.*;

public class TlsDriver {
    static String q(String s) {
        if (s == null) return "\"\"";
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.append('"').toString();
    }

    public static void main(String[] a) throws Exception {
        if (a.length != 4) { System.err.println("usage: ARM PORT NAME CAFILE"); System.exit(2); }
        String arm = a[0], name = a[2], cafile = a[3];
        int port = Integer.parseInt(a[1]);
        if (!arm.equals("https") && !arm.equals("socket")) { System.err.println("bad arm"); System.exit(2); }
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        try (InputStream in = new FileInputStream(cafile)) {
            ks.setCertificateEntry("root", CertificateFactory.getInstance("X.509").generateCertificate(in));
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ks);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, tmf.getTrustManagers(), null);

        boolean err = false, done = false, app = false;
        String emsg = "", ver = "";
        Socket raw = new Socket();
        raw.connect(new InetSocketAddress("127.0.0.1", port), 30000);
        raw.setSoTimeout(30000);
        SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket(raw, name, port, true);
        SSLParameters p = s.getSSLParameters();
        p.setServerNames(List.of(new SNIHostName(name)));
        if (arm.equals("https")) p.setEndpointIdentificationAlgorithm("HTTPS");
        s.setSSLParameters(p);
        try {
            s.startHandshake();
            done = true;
            ver = s.getSession().getProtocol();
            OutputStream os = s.getOutputStream();
            os.write("ping\n".getBytes(StandardCharsets.US_ASCII));
            os.flush();
            BufferedReader r = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.US_ASCII));
            String line = r.readLine();
            app = "pong".equals(line);
        } catch (IOException e) {
            if (!done) { err = true; emsg = e.getClass().getName() + ": " + e.getMessage(); }
        } finally {
            try { s.close(); } catch (IOException ignored) { }
        }
        System.out.println("{\"arm\":" + q(arm) + ",\"lib_version\":" + q(System.getProperty("java.runtime.version"))
            + ",\"returned_error\":" + err + ",\"error\":" + q(emsg) + ",\"handshake_done\":" + done
            + ",\"status_signal\":false,\"status\":{},\"app_ok\":" + app + ",\"version\":" + q(ver) + "}");
    }
}
