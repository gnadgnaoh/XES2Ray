import android.content.Context;
import android.net.TetheringManager;
import android.os.Build;
import android.os.Looper;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/** Has Android share its network with whoever is behind an interface. The phone runs it with app_process, as the system. */
public class Share {
    /** For virtual machines, which are the only ones whose interface has nothing to do with real devices. */
    private static final int VIRTUAL = 7;

    /** Argument: the interface. Until Android 15 it has to look like one for USB, and later it has to be the one for virtual machines. */
    public static void main(String[] arguments) throws Exception {
        Looper.prepareMainLooper();
        Object thread = Class.forName("android.app.ActivityThread").getMethod("systemMain").invoke(null);
        Context context = (Context) thread.getClass().getMethod("getSystemContext").invoke(thread);
        Object result = Build.VERSION.SDK_INT < 36 ? tether(context, arguments[0]) : start(context);
        System.out.println(result.equals(0) ? "it is shared" : "failed: " + result);
        System.exit(0);
    }

    private static Object tether(Context context, String device) throws Exception {
        Object manager = context.getSystemService(Build.VERSION.SDK_INT < 30 ? "connectivity" : "tethering");
        return manager.getClass().getMethod("tether", String.class).invoke(manager, device);
    }

    private static Object start(Context context) throws Exception {
        CompletableFuture<Object> result = new CompletableFuture<>();
        TetheringManager.TetheringRequest request = new TetheringManager.TetheringRequest.Builder(VIRTUAL).build();
        context.getSystemService(TetheringManager.class).startTethering(request, Runnable::run, new TetheringManager.StartTetheringCallback() {
            @Override
            public void onTetheringStarted() {
                result.complete(0);
            }

            @Override
            public void onTetheringFailed(int error) {
                result.complete(error);
            }
        });
        return result.get(20, TimeUnit.SECONDS);
    }
}
