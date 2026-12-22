import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;

/** Talks to a host the way apps do. The phone runs it with app_process. */
public class Fetch {
    private static final int LIMIT = 5000;

    /** Arguments: tcp or udp, a host and a port. */
    public static void main(String[] arguments) {
        try {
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
