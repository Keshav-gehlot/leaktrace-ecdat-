import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.HexFormat;

/** Runs the methods of org.leaktrace.agent.Crypto for tests/phone/java.py: one call a line, "name arg arg", numbers as they are, bytes as x and hex. */
public class Harness {
    public static void main(String[] a) throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
        for (String line; (line = in.readLine()) != null; ) {
            String[] w = line.split(" ");
            Object[] args = new Object[w.length - 1];
            for (int i = 1; i < w.length; i++) args[i - 1] = w[i].startsWith("x") ? HexFormat.of().parseHex(w[i].substring(1)) : (Object) Integer.valueOf(w[i]);
            String out = "! no such method";
            for (Method m : Class.forName("org.leaktrace.agent.Crypto").getMethods()) {
                if (!m.getName().equals(w[0])) continue;
                try {
                    Object got = m.invoke(null, args);
                    out = got == null ? "none" : got instanceof byte[] b ? "x" + HexFormat.of().formatHex(b) : got.toString();
                } catch (InvocationTargetException e) {
                    out = "! " + e.getCause();
                }
            }
            System.out.println(out.replace('\n', ' '));
            System.out.flush();
        }
    }
}
