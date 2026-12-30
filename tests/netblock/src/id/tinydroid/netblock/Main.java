package id.tinydroid.netblock;

import android.app.Activity;
import android.net.ConnectivityManager;
import android.net.NetworkInfo;
import android.os.Bundle;
import android.util.Log;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;

/** Reports to the log whether the network looks present, resolves a name and opens a socket. */
public class Main extends Activity {
    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        new Thread(() -> {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            NetworkInfo n = cm == null ? null : cm.getActiveNetworkInfo();
            Log.i("NetBlock", "online=" + (n != null && n.isConnected()));
            String dns;
            try { InetAddress.getByName("example.com"); dns = "ok"; }
            catch (Throwable e) { dns = e.getClass().getSimpleName(); }
            Log.i("NetBlock", "dns=" + dns);
            String sock;
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress("10.0.2.2", 1), 1000);
                sock = "connected";
            } catch (Throwable e) { sock = e.getClass().getSimpleName() + ":" + String.valueOf(e.getMessage()); }
            Log.i("NetBlock", "socket=" + sock);
        }, "netblock").start();
    }
}
