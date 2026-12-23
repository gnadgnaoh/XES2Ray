import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;

/** Talks to a host the way apps do. The phone runs it with app_process. */
public class Fetch {
    private static final int LIMIT = 5000;

    /** Arguments: tcp or udp, a host and a port. Or log, and where xes2rayd listens. */
    public static void main(String[] arguments) {
        try {
            if (arguments[0].equals("log")) {
                System.out.println(log(arguments[1]));
                System.exit(0);
            }
            InetAddress address = InetAddress.getByName(arguments[1]);
            int port = Integer.parseInt(arguments[2]);
            byte[] question = ("GET / HTTP/1.0\r\nHost: " + arguments[1] + "\r\n\r\n").getBytes();
            byte[] answer = arguments[0].equals("tcp") ? tcp(address, port, question) : udp(address, port, question);
            System.out.println(new String(answer));
        } catch (IOException e) {
            System.out.println("failed: " + e);
        }
        System.exit(0);
    }

    /** Everything that happened, in the form of JSON. */
    private static String log(String door) throws IOException {
        try (LocalSocket socket = new LocalSocket()) {
            socket.connect(new LocalSocketAddress(door, LocalSocketAddress.Namespace.FILESYSTEM));
            byte[] question = "{\"id\":1,\"method\":\"log\"}".getBytes();
            DataOutputStream output = new DataOutputStream(socket.getOutputStream());
            output.writeInt(question.length);
            output.write(question);
            DataInputStream input = new DataInputStream(socket.getInputStream());
            while (true) {
                byte[] answer = new byte[input.readInt()];
                input.readFully(answer);
                // There may be news in between.
                if (new String(answer).contains("\"id\":1")) return new String(answer);
            }
        }
    }

    private static byte[] tcp(InetAddress address, int port, byte[] question) throws IOException {
        try (Socket socket = new Socket()) {
            socket.setSoTimeout(LIMIT);
            socket.connect(new InetSocketAddress(address, port), LIMIT);
            socket.getOutputStream().write(question);
            ByteArrayOutputStream answer = new ByteArrayOutputStream();
            byte[] part = new byte[4096];
            for (int count; (count = socket.getInputStream().read(part)) > 0; ) answer.write(part, 0, count);
            return answer.toByteArray();
        }
    }

    private static byte[] udp(InetAddress address, int port, byte[] question) throws IOException {
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(LIMIT);
            socket.send(new DatagramPacket(question, question.length, address, port));
            DatagramPacket answer = new DatagramPacket(new byte[4096], 4096);
            socket.receive(answer);
            return java.util.Arrays.copyOf(answer.getData(), answer.getLength());
        }
    }
}
