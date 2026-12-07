package com.redteamlab.agent;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.MalformedURLException;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/** Minimal authenticated HTTP transport. No third-party networking libraries. */
public final class Transport {
    private static final int TIMEOUT_MS = 12_000;
    private static final int MAX_BODY = 8_192;

    private Transport() {
    }

    public static final class Result {
        public final boolean ok;
        public final int status;
        public final String body;
        public final String error;

        private Result(boolean ok, int status, String body, String error) {
            this.ok = ok;
            this.status = status;
            this.body = body == null ? "" : body;
            this.error = error == null ? "" : error;
        }

        static Result success(int status, String body) {
            return new Result(true, status, body, "");
        }

        static Result failure(int status, String body, String error) {
            return new Result(false, status, body, error);
        }

        public String describe() {
            if (ok) return "HTTP " + status;
            if (status > 0) return "HTTP " + status + (error.isEmpty() ? "" : " " + error);
            return error.isEmpty() ? "request failed" : error;
        }
    }

    public static Result getHealth(String endpoint, String token, boolean allowCleartext) {
        HttpURLConnection conn = null;
        try {
            URL url = url(endpoint, "/health", allowCleartext);
            conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(TIMEOUT_MS);
            conn.setReadTimeout(TIMEOUT_MS);
            conn.setInstanceFollowRedirects(false);
            if (!token.isEmpty()) {
                conn.setRequestProperty("Authorization", bearer(token));
            }
            int status = conn.getResponseCode();
            String body = read(conn, status);
            if (status >= 200 && status < 300) return Result.success(status, body);
            return Result.failure(status, body, "health check failed");
        } catch (Exception exc) {
            return Result.failure(0, "", safeError(exc));
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    public static Result postJson(String endpoint, String path, String token,
                                  JSONObject payload, boolean allowCleartext) {
        HttpURLConnection conn = null;
        try {
            byte[] bytes = payload.toString().getBytes(StandardCharsets.UTF_8);
            URL url = url(endpoint, path, allowCleartext);
            conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(TIMEOUT_MS);
            conn.setReadTimeout(TIMEOUT_MS);
            conn.setInstanceFollowRedirects(false);
            conn.setDoOutput(true);
            conn.setRequestProperty("Authorization", bearer(token));
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            conn.setRequestProperty("Accept", "application/json");
            conn.setFixedLengthStreamingMode(bytes.length);

            try (OutputStream out = conn.getOutputStream()) {
                out.write(bytes);
            }
            int status = conn.getResponseCode();
            String body = read(conn, status);
            if (status >= 200 && status < 300) return Result.success(status, body);
            return Result.failure(status, body, "POST " + path + " rejected");
        } catch (Exception exc) {
            return Result.failure(0, "", safeError(exc));
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static String bearer(String token) {
        String value = token.trim();
        if (value.toLowerCase().startsWith("bearer ")) return value;
        return "Bearer " + value;
    }

    private static URL url(String endpoint, String path, boolean allowCleartext)
            throws MalformedURLException, IOException {
        String base = endpoint == null ? "" : endpoint.trim();
        while (base.endsWith("/")) base = base.substring(0, base.length() - 1);
        if (base.isEmpty()) throw new IOException("Endpoint is not configured");
        if (!base.startsWith("http://") && !base.startsWith("https://")) {
            base = "https://" + base;
        }
        URL url = new URL(base + (path.startsWith("/") ? path : "/" + path));
        if ("http".equalsIgnoreCase(url.getProtocol()) && !allowCleartext) {
            String host = url.getHost() == null ? "" : url.getHost().toLowerCase();
            boolean local = host.equals("localhost") || host.equals("127.0.0.1") || host.equals("::1");
            if (!local) {
                throw new IOException("Plain HTTP to a remote host is disabled; use HTTPS or enable the toggle");
            }
        }
        return url;
    }

    private static String read(HttpURLConnection conn, int status) throws IOException {
        InputStream stream = status >= 400 ? conn.getErrorStream() : conn.getInputStream();
        if (stream == null) return "";
        StringBuilder sb = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(stream, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null && sb.length() < MAX_BODY) {
                sb.append(line).append('\n');
            }
        }
        return sb.toString().trim();
    }

    private static String safeError(Exception exc) {
        String message = exc.getMessage();
        if (message == null || message.trim().isEmpty()) {
            return exc.getClass().getSimpleName();
        }
        String trimmed = message.trim();
        return trimmed.length() > 240 ? trimmed.substring(0, 240) + "…" : trimmed;
    }
}
