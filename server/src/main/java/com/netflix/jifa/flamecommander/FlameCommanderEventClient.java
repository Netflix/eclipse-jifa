package com.netflix.jifa.flamecommander;

import com.google.gson.Gson;
import com.google.gson.JsonParseException;
import com.google.gson.annotations.SerializedName;
import com.netflix.metatron.ipc.security.MetatronSslContext;
import org.eclipse.jifa.server.service.impl.netflix.InstanceCommand;
import org.springframework.beans.factory.annotation.Value;
import javax.net.ssl.HttpsURLConnection;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

/** Loads FlameCommander metadata for the heap-dump access decision. */
public class FlameCommanderEventClient {
    private static final int CONNECT_TIMEOUT_MILLIS = 2_000;
    private static final int READ_TIMEOUT_MILLIS = 5_000;
    private static final Pattern APPLICATION = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,127}");

    @Value("${fc.flamecommanderApi}")
    private String flamecommanderApi;

    public FlameCommanderEventClient() {
    }

    public FlameCommanderEventClient(String flamecommanderApi) {
        this(flamecommanderApi, new HttpsEventTransport());
    }

    private EventTransport transport = new HttpsEventTransport();

    public FlameCommanderEventClient(String flamecommanderApi, EventTransport transport) {
        this.flamecommanderApi = flamecommanderApi;
        this.transport = transport;
    }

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
    }

    String getFcProfileLookupUrl(InstanceCommand ic) {
        return flamecommanderApi + "api/jifa/fc-event/" + ic.instanceId() + "/" + ic.commandId();
    }

    /** Returns the sole valid event, or null when FC has no matching event. */
    public FcEvent loadEvent(InstanceCommand ic) throws IOException {
        EventTransport.Response response = transport.get(getFcProfileLookupUrl(ic));
        if (response.statusCode() == HttpURLConnection.HTTP_NOT_FOUND) {
            return null;
        }
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new IOException("FlameCommander returned HTTP " + response.statusCode());
        }

        final FcEvent[] events;
        try {
            events = new Gson().fromJson(response.body(), FcEvent[].class);
        } catch (JsonParseException | IllegalStateException e) {
            throw new IOException("FlameCommander returned malformed JSON", e);
        }
        if (events == null || events.length != 1 || events[0] == null
            || events[0].application == null || !APPLICATION.matcher(events[0].application).matches()) {
            throw new IOException("FlameCommander returned an invalid event");
        }
        return events[0];
    }

    @FunctionalInterface
    interface EventTransport {
        Response get(String url) throws IOException;

        record Response(int statusCode, String body) { }
    }

    private static final class HttpsEventTransport implements EventTransport {
        @Override
        public Response get(String url) throws IOException {
            HttpsURLConnection connection = (HttpsURLConnection) new URL(url).openConnection();
            connection.setConnectTimeout(CONNECT_TIMEOUT_MILLIS);
            connection.setReadTimeout(READ_TIMEOUT_MILLIS);
            connection.setSSLSocketFactory(MetatronSslContext.forClient("flamecommander").getSocketFactory());
            // MetatronSslContext's application-name verifier remains the server identity check.
            connection.setHostnameVerifier((hostname, session) -> true);
            try {
                int status = connection.getResponseCode();
                if (status < 200 || status >= 300) {
                    return new Response(status, "");
                }
                try (InputStreamReader reader = new InputStreamReader(connection.getInputStream(), StandardCharsets.UTF_8);
                     BufferedReader buffered = new BufferedReader(reader)) {
                    return new Response(status, buffered.lines()
                            .reduce("", (left, right) -> left.isEmpty() ? right : left + "\n" + right));
                }
            } finally {
                connection.disconnect();
            }
        }
    }
}
