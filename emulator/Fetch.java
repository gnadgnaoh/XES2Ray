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

    /**
     * Arguments: tcp or udp, a host and a port. Or name and a host, for its address. Or log, status or stop,
     * and where xes2rayd listens.
     */
    public static void main(String[] arguments) {
        try {
            System.out.println(answer(arguments));
        } catch (IOException e) {
            System.out.println("failed: " + e);
        }
        System.exit(0);
    }

    private static String answer(String[] arguments) throws IOException {
        switch (arguments[0]) {
            case "log": return hear("log", arguments[1], "\"id\":1");
            case "status": return hear("log", arguments[1], "\"event\":\"status\"");
            case "stop": return hear("stop", arguments[1], "\"id\":1");
        }
        InetAddress address = InetAddress.getByName(arguments[1]);
        if (arguments[0].equals("name")) return address.getHostAddress();
        int port = Integer.parseInt(arguments[2]);
        byte[] question = ("GET / HTTP/1.0\r\nHost: " + arguments[1] + "\r\n\r\n").getBytes();
        return new String(arguments[0].equals("tcp") ? tcp(address, port, question) : udp(address, port, question));
    }

    /** What the daemon says in the first message with these words, after it was asked to do something. */
    private static String hear(String method, String door, String words) throws IOException {
        try (LocalSocket socket = new LocalSocket()) {
            socket.connect(new LocalSocketAddress(door, LocalSocketAddress.Namespace.FILESYSTEM));
            byte[] question = ("{\"id\":1,\"method\":\"" + method + "\"}").getBytes();
            DataOutputStream output = new DataOutputStream(socket.getOutputStream());
            output.writeInt(question.length);
            output.write(question);
            DataInputStream input = new DataInputStream(socket.getInputStream());
            while (true) {
                byte[] answer = new byte[input.readInt()];
                input.readFully(answer);
                if (new String(answer).contains(words)) return new String(answer);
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
