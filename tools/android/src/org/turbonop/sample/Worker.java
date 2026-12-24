package org.turbonop.sample;

/** A service that does nothing. */
public class Worker extends android.app.Service {
    @Override
    public android.os.IBinder onBind(android.content.Intent intent) {
        Runnable r = () -> stopSelf();
        r.run();
        return null;
    }
}
