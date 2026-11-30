package org.eclipse.jifa.server.service.impl.netflix;

import java.io.IOException;
import java.io.InputStreamReader;
import java.net.URL;

import javax.net.ssl.HttpsURLConnection;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import com.google.gson.Gson;
import com.google.gson.annotations.SerializedName;
import com.netflix.metatron.ipc.security.MetatronSslContext;

import lombok.extern.slf4j.Slf4j;

/**
 * Looks up the FlameCommander event of a heap dump.
 *
 * <p>{@code com.netflix.jifa.security.HeapDumpAccess} makes the access decision. This class only supplies the
 * FlameCommander metadata.</p>
 */
@Component
@Slf4j
public class NetflixGandalfUserAccessService {
    // create a threadlocal to track the Netflix token
    public static final ThreadLocal<String> STEP_UP_TOKEN = ThreadLocal.withInitial(() -> null);

    @Value("${fc.flamecommanderApi}")
    private String flamecommanderApi;

    public static class FcEvent {
        @SerializedName("account_id")
        String accountId;
        String application;
        String stack;
        String region;

        public String getApplication() {
            return application;
        }

        public void setApplication(String application) {
            this.application = application;
        }

        @Override
        public String toString() {
            return "FcEvent{" +
                "accountId='" + accountId + '\'' +
                ", application='" + application + '\'' +
                ", stack='" + stack + '\'' +
                ", region='" + region + '\'' +
                '}';
        }
    }

    String getFcProfileLookupUrl(InstanceCommand ic) {
        return flamecommanderApi + "api/jifa/fc-event/" + ic.instanceId + "/" + ic.commandId;
    }

    /**
     * @return the event, or {@code null} if FlameCommander returns no event or several events
     */
    public FcEvent loadFlamecommanderEvent(InstanceCommand ic) throws IOException {
        final String eventUrl = getFcProfileLookupUrl(ic);
        HttpsURLConnection connection = (HttpsURLConnection) new URL(eventUrl).openConnection();
        connection.setSSLSocketFactory(MetatronSslContext.forClient("flamecommander").getSocketFactory());
        connection.setHostnameVerifier((hostname, session) -> true);
        FcEvent[] events = new Gson().fromJson(new InputStreamReader(connection.getInputStream()), FcEvent[].class);
        return (events.length == 1) ? events[0] : null;
    }
}
